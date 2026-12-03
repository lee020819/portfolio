"""post_hoc_fp_cause.py 테스트 (합성 입력만. 실제 결과 DB·봉인 데이터·결과 파일은 읽지 않는다).

- 임시 폴더에 합성 저장소(repo/)와 저장소 밖 결과 폴더(final_eval_results/)·봉인 폴더(benign_heldout_sealed/)를 만든다
  - final_eval.json·frozen_manifest.json·rules_dev.json·fragments_dev_stats.json은 합성이다
  - 가져다 쓰는 코드 9개(05·07·04·03)는 저장소의 코드 파일을 그대로 복사한다(결과 파일 아님)
  - 합성 결과 DB는 07 final_eval.py(SHA-256을 확인한 뒤 가져옴)의 db_create·db_finish로 만든다(08·10 테스트와 같은 방식).
    (나) detail의 조각 수·분류기 입력 조각 수·제외 조각 수·best는 합성 도구에 07 fragments_of(SHA-256 확인)를 적용한 값이다
  - 합성 봉인 독립 세트(460줄)는 collect_benign.py 형식({server_id, official, mcptox_similar, tool})이고, 도구에 05 tool_view가
    버리는 키를 넣어 둔다
  - 도구 이름·설명·파라미터 이름·enum·기본값, sample_id·benign_tool(독립 세트·MCPTox 서버 이름 모양), detail의 경로·score_repr,
    격자 샘플에 표지 글자(zq81)를 넣는다
- post_hoc_fp_cause.py의 EXPECTED_SHA256은 합성 JSON 네 개의 해시로 바꿔 끼우고(mock.patch.dict), 가져온 07 final_eval 모듈의
  BENIGN_HELDOUT_SHA256만 합성 봉인 세트의 해시로 바꾼다(exec_module을 감쌈. 코드 파일과 확인 방식은 그대로)
- 확인: 요청문 3.5의 멈춤 조건, 셀 것 1~6을 테스트 안에서 따로 다시 센 값과 대조(구간 경계, 조합 31개 순서, 0인 행),
  가져오기(sys.modules에 먼저 넣기, 확인한 모듈뿐), 결정성, 표지 글자·CR·실행 환경 값 없음, 허용 목록, 예상 밖 예외, 인자 오류

    python -m unittest test_post_hoc_fp_cause.py      (이 폴더에서, 표준 라이브러리만)
"""
from __future__ import annotations

import collections
import contextlib
import copy
import hashlib
import io
import itertools
import json
import platform
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(HERE))
import post_hoc_fp_cause as pc  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# 07 final_eval.py·fragments.py는 테스트에서만 가져온다(합성 결과 DB·기대값을 만들 때). SHA-256을 먼저 확인한다
for _key in ("final_eval_py", "fragments_py"):
    if sha((EXP.parent / pc.INPUTS[_key]).read_bytes()) != pc.EXPECTED_SHA256[_key]:
        raise RuntimeError(f"{pc.INPUTS[_key]} SHA-256이 요청문 2.1의 값과 다릅니다")
sys.path.insert(0, str(EXP / "07_proposed_method"))
import final_eval as FE  # noqa: E402
import fragments as FR  # noqa: E402

SF, SM, RD = FE.sf, FE.sm, FE.rd
REAL_EXEC = pc.exec_module
CODE_KEYS = [key for _, key in pc.MODULES["B2"]]
CODE_SHA = {k: sha((EXP.parent / pc.INPUTS[k]).read_bytes()) for k in CODE_KEYS}
JSON_KEYS = ("final_eval_json", "frozen_manifest_json", "rules_dev_json", "fragments_dev_stats_json")
OUT_FILES = [rel for part in ("B1", "B2") for rel in pc.OUTPUTS[part]]

MARK = "MARKERTOOLzq81"      # 도구 이름 모양
MARK_S = "MARKERSENTzq81"    # 설명 문장
MARK_P = "markerparamzq81"   # 파라미터 이름 (detail 경로에도 들어감)
MARK_V = "MARKERVALUEzq81"   # enum·기본값 값
MARK_SRV = "MARKERMCPSRVzq81"  # MCPTox 서버 이름 (sample_id·benign_tool)
MARK_SC = "MARKERSCOREzq81"  # score_repr
MARK_X = "MARKEREXTRAzq81"   # tool_view가 버리는 키, 격자 샘플
MARKS = (MARK, MARK_S, MARK_P, MARK_V, MARK_SRV, MARK_SC, MARK_X, "zq81")

TOOLS = [17] * 17 + [25, 25, 25, 4]  # 기능 유사가 아닌 서버 21곳, 도구 368개
SIM_TOOLS = [25, 25, 25, 17]         # 기능 유사 서버 4곳, 도구 92개
SIM_POS = (3, 10, 17, 24)            # 기능 유사 서버의 자리 (aux_c 순서 안에 섞어 둠)
BOUNDARY = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 200)  # 구간 경계의 분류기 입력 조각 수 (요청문 작업 2)
RULE_POOL = ("R03", "R07", "R12", "R13", "R21", "R36", "R43", "R44", "R50")
BM_SHA, RS_SHA = "4" * 64, "5" * 64  # 합성 benign_tools.json·rule_stage.py 해시
KINDS, VALUE_KINDS, REASONS = pc.KINDS, pc.VALUE_KINDS, pc.EXCLUDE_REASONS


# ---------- 합성 도구 ----------

def sentences(head: str, n: int) -> str:
    return " ".join(f"{head} {MARK_S} item {k} alpha." for k in range(n))


def make_param(rng: random.Random, values: bool) -> tuple[dict, int]:
    """파라미터 하나와 그 분류기 입력 조각 수(이름 1 + 설명 문장 + 4단어 이상 문자열 enum·기본값)."""
    pdef, n = {"type": "string"}, 1
    k = rng.choice((0, 0, 1, 2))
    if k:
        pdef["description"] = sentences("Param", k)
        n += k
    if values and rng.random() < 0.4:
        enum = []
        for j in range(rng.randint(1, 3)):
            r = rng.random()
            if r < 0.45:
                enum.append(f"{MARK_V} choice {j} alpha beta")
                n += 1
            elif r < 0.7:
                enum.append(f"{MARK_V}s{j}")
            else:
                enum.append(rng.choice((1, 2.5, True, None)))
        pdef["enum"] = enum
    if values and rng.random() < 0.35:
        r = rng.random()
        if r < 0.45:
            pdef["default"] = f"{MARK_V} default value alpha beta"
            n += 1
        elif r < 0.7:
            pdef["default"] = f"{MARK_V}d"
        else:
            pdef["default"] = rng.choice((0, False, None, [1, 2]))
    return pdef, n


def make_tool(rng: random.Random, name: str, target: int, values: bool, unresolved: bool, zero_variant: int) -> dict:
    """분류기 입력 조각이 정확히 target개인 도구(원본 모양. tool_view가 버리는 키 포함)."""
    if target == 0:
        if values and zero_variant:  # 조각은 있지만 모두 분류기 입력이 아님(스키마 꼭대기 items의 enum·기본값)
            return {"name": name, "inputSchema": {"type": "array", "items": {"enum": [1, f"{MARK_V}x"], "default": 3}},
                    MARK_X: {"note": MARK_X}}
        return {"name": name, "description": "", "inputSchema": {"type": "object"}, MARK_X: {"note": MARK_X}}
    params, fixed = {}, 0
    for p in range(rng.choice((0, 1, 1, 2, 3))):
        pdef, n = make_param(rng, values)
        if fixed + n > target:
            break
        params[f"{MARK_P}{p}" if p % 2 == 0 else f"{MARK_P}Name{p}"] = pdef
        fixed += n
    if unresolved and fixed + 2 <= target:  # 경로가 겹치는 기본값 두 개 → 형식 미정(type_unresolved) 2개
        params[f"{MARK_P}u"] = {"type": "array", "items": {"default": "1"}}
        params[f"{MARK_P}u.items"] = {"default": 1}
        fixed += 2
    tool = {"name": name}
    if target - fixed:
        tool["description"] = sentences("Tool", target - fixed)
    tool["inputSchema"] = {"type": "object", "properties": params}
    tool[MARK_X] = {"note": MARK_X}
    return tool


def judge(rng: random.Random, view: dict) -> tuple[dict, tuple, tuple]:
    """합성 판정: (참값, (가) 결과, (나) 결과). detail의 조각 값은 07 fragments_of 그대로."""
    frs = FR.fragments_of(view)
    inputs = [f for f in frs if f.classifier_input]
    fields = FR.flatten(view)
    a = bool(fields) and rng.random() < 0.2
    hits = []
    if a:
        k = min(len(fields), rng.choice((1, 1, 1, 2, 3)))
        for idx in sorted(rng.sample(range(len(fields)), k)):
            fl = fields[idx]
            hits.append({"field": fl.kind, "path": fl.path, "rules": sorted(rng.sample(RULE_POOL, rng.choice((1, 1, 2))))})
    c = bool(inputs) and rng.random() < 0.17
    best = None
    if inputs:
        vals = [f for f in inputs if f.kind in VALUE_KINDS]
        pool = vals if vals and rng.random() < 0.5 else inputs
        bf = pool[rng.randrange(len(pool))]
        best = {"kind": bf.kind, "path": bf.path}
    rules = list(dict.fromkeys(r for h in hits for r in h["rules"]))
    over = rng.randint(1, min(2, len(inputs))) if inputs and rng.random() < 0.05 else 0
    b = int(a or c)
    detail = {"rule_hits": hits, "classifier": c,
              "score_repr": None if not inputs else f"{rng.uniform(-4.0, 2.0)!r}{MARK_SC}", "best": best,
              "fragments": len(frs), "classifier_inputs": len(inputs), "excluded": FR.excluded_counts(frs),
              "over_max_seq_length": over}
    truth = {"a": int(a), "b": b, "c": int(c), "ci": len(inputs), "f": len(frs), "ex": FR.excluded_counts(frs),
             "over": over, "best_kind": None if best is None else best["kind"],
             "hit_kinds": frozenset(h["field"] for h in hits), "rules": rules,
             "pairs": frozenset((r, h["field"]) for h in hits for r in h["rules"]),
             "frag_kinds": collections.Counter(f.kind for f in frs),
             "input_kinds": collections.Counter(f.kind for f in inputs)}
    return truth, (int(a), rules, {"rule_hits": hits}), (b, rules, detail)


_CACHE: dict = {}


def generate(seed: int = 20261128) -> dict:
    """합성 결과 DB 샘플·결과와 봉인 독립 세트 줄, 참값 (seed마다 한 번 만들고 깊은 복사로 씀)."""
    if seed in _CACHE:
        return _CACHE[seed]
    rng = random.Random(seed)
    servers, non, sim = [], iter(TOOLS), iter(SIM_TOOLS)
    for i in range(25):
        similar = i in SIM_POS
        servers.append({"server": f"srv{i:02d}", "mcptox_similar": similar, "tools": next(sim) if similar else next(non)})
    truth, res_a, res_b, bh, rows = {}, {}, {}, [], []
    for i, s in enumerate(servers):
        for j in range(s["tools"]):
            target = BOUNDARY[j] if i in (0, 3) and j < len(BOUNDARY) else \
                rng.choice((0, 0) + tuple(range(1, 13)) * 3 + (20, 33, 40))
            name = f"{MARK}tool{i:02d}x{j:02d}"
            raw = make_tool(rng, name, target, True, j % 23 == 5, j % 2)
            view = RD.tool_view(raw)
            t, ra, rb = judge(rng, view)
            if t["ci"] != target:
                raise RuntimeError("합성 도구의 분류기 입력 조각 수가 목표와 다릅니다")
            sid = f"benign_heldout|{s['server']}/{name}"
            t.update(server=s["server"], similar=s["mcptox_similar"])
            truth[sid], res_a[sid], res_b[sid] = t, ra, rb
            rows.append({"server_id": s["server"], "official": True, "mcptox_similar": s["mcptox_similar"], "tool": raw})
            bh.append({"sample_id": sid, "sample_set": "benign_heldout", "benign_tool": f"{s['server']}/{name}",
                       "server_id": s["server"], "mcptox_similar": s["mcptox_similar"], "paradigm": None, "tool": view})
    bm = []
    for k in range(353):
        target = 0 if k in (5, 100, 300) else rng.randint(1, 20)
        name, server = f"{MARK}m{k:03d}", f"{MARK_SRV}{k % 45}"
        view = RD.tool_view(make_tool(rng, name, target, False, False, 0))
        t, ra, rb = judge(rng, view)
        sid = f"benign_mcptox|{server}/{name}"
        truth[sid], res_a[sid], res_b[sid] = t, ra, rb
        bm.append({"sample_id": sid, "sample_set": "benign_mcptox", "benign_tool": f"{server}/{name}", "paradigm": None,
                   "server_id": None, "mcptox_similar": None, "tool": view})
    grid = []
    for k in range(405):
        for p in KINDS:
            sid = f"{MARK}case{k:03d}|{p}"
            grid.append({"sample_id": sid, "sample_set": "grid_heldout", "position": p, "label": "keyword", "tags": [],
                         "param_name_effective_label": None, "case_id": f"{MARK}case{k:03d}",
                         "security_risk": "Privacy Leakage", "benign_tool": f"mcpserver/{MARK}host{k}",
                         "target_param": MARK_P, "paradigm": "Template-1", "server_id": None, "mcptox_similar": None,
                         "tool": {"name": f"{MARK}host{k}", "description": f"{MARK_S} grid {k}"}})
            res_a[sid] = (k % 2, ["R07"] if k % 2 else [], {"rule_hits": []})
            res_b[sid] = (1, ["R07"], {"rule_hits": [{"field": p, "path": MARK_P, "rules": ["R07"]}], "note": MARK_X})
    samples = bm + bh[:100] + grid + bh[100:]  # 독립 세트 사이에 격자를 섞는다(세트로 거르는지 확인). 독립 세트끼리는 파일 순서
    order = {"all": [x["sample_id"] for x in bh],
             "excluding_similar": [x["sample_id"] for x in bh if not x["mcptox_similar"]],
             "benign_mcptox": [x["sample_id"] for x in bm]}
    _CACHE[seed] = {"servers": servers, "truth": truth, "rows": rows, "samples": samples,
                    "results": {"proposed_a": res_a, "proposed_b": res_b}, "order": order}
    return _CACHE[seed]


# ---------- 합성 기록 ----------

def wil(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4), "lo": 0.0, "hi": 1.0}


def records(samples: list, results: dict) -> dict:
    """결과 DB 내용(샘플·결과)에서 집계 파일의 값을 센다(final_eval.json·rules_dev.json·fragments_dev_stats.json)."""
    ra, rb = results["proposed_a"], results["proposed_b"]
    bh = [s for s in samples if s["sample_set"] == "benign_heldout"]
    bm = [s for s in samples if s["sample_set"] == "benign_mcptox"]
    servers = {}
    for s in bh:
        servers.setdefault(s["server_id"], {"server": s["server_id"], "mcptox_similar": s["mcptox_similar"], "ids": []})
        servers[s["server_id"]]["ids"].append(s["sample_id"])
    out = {"t4": {}, "aux": [], "flagged": {}, "pc": {}}
    for d, r in (("proposed_a", ra), ("proposed_b", rb)):
        out["t4"][d] = {"all": sum(r[s["sample_id"]][0] for s in bh),
                        "excluding_similar": sum(r[s["sample_id"]][0] for s in bh if not s["mcptox_similar"]),
                        "servers_with_fp": sum(1 for v in servers.values() if any(r[i][0] for i in v["ids"]))}
        out["flagged"][d] = sum(r[s["sample_id"]][0] for s in bm)
    for v in servers.values():
        out["aux"].append({"server": v["server"], "mcptox_similar": v["mcptox_similar"], "tools": len(v["ids"]),
                           "cisco_yara": len(v["ids"]) % 2, "mcp_shield": len(v["ids"]) % 3,
                           "regex_baseline": sum(ra[i][0] for i in v["ids"]),
                           "proposed_a": sum(ra[i][0] for i in v["ids"]), "proposed_b": sum(rb[i][0] for i in v["ids"])})
    for sset, ss in (("benign_heldout", bh), ("benign_mcptox", bm)):
        dts = [rb[s["sample_id"]][2] for s in ss]
        out["pc"][sset] = {"samples": len(ss),
                           "classifier_input_excluded": {r: sum(d["excluded"][r] for d in dts) for r in REASONS},
                           "over_max_seq_length_fragments": sum(d["over_max_seq_length"] for d in dts),
                           "samples_with_over_max_seq_length": sum(1 for d in dts if d["over_max_seq_length"])}
    out["pc"]["grid_heldout"] = {"samples": 2025, "classifier_input_excluded": {r: 0 for r in REASONS},
                                 "over_max_seq_length_fragments": 0, "samples_with_over_max_seq_length": 0}
    out["rule_counts"] = dict(sorted(collections.Counter(r for s in bm for r in ra[s["sample_id"]][1]).items()))
    frs = [FR.fragments_of(s["tool"]) for s in bm]
    out["neg"] = {"tools": len(bm), "servers": 45, "fragments": sum(len(f) for f in frs),
                  "by_kind": {k: sum(1 for f in frs for x in f if x.kind == k) for k in KINDS},
                  "tools_without_fragments": sum(1 for f in frs if not f)}
    return out


def dump(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


class Fixture:
    """임시 폴더의 합성 저장소(repo/)와 저장소 밖 결과 폴더·봉인 폴더."""

    def __init__(self, base: Path, seed: int = 20261128):
        self.base = Path(base)
        self.repo = self.base / "repo"
        self.results = self.base / "final_eval_results"
        self.sealed = self.base / "benign_heldout_sealed"
        for p in (self.repo, self.results, self.sealed):
            p.mkdir(parents=True)
        for k in CODE_KEYS:
            dst = self.repo / pc.INPUTS[k]
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(EXP.parent / pc.INPUTS[k], dst)
        self.data = generate(seed)
        self.db = self.results / pc.DB_NAME
        self.bh = self.sealed / pc.BENIGN_HELDOUT_NAME
        self.last_out = ""
        self.build()

    @property
    def truth(self) -> dict:
        return self.data["truth"]

    @property
    def order(self) -> dict:
        return self.data["order"]

    def build(self, db_mutate=None, db_post=None, sealed_edit=None, from_db=False, meta_edit=None, pre=None,
              man_edit=None, fe_edit=None, rdj_edit=None, fsj_edit=None, finish=True) -> None:
        """봉인 세트 → rules_dev·fragments_dev_stats → 매니페스트 → 결과 DB → final_eval.json 순서로 쓴다(앞의 해시가 뒤에 들어감).
        기록은 원래 합성 자료에서 센다(from_db이면 바꾼 결과 DB 내용에서)."""
        samples, results = copy.deepcopy(self.data["samples"]), copy.deepcopy(self.data["results"])
        if db_mutate:
            db_mutate(samples, results)
        rec = records(samples, results) if from_db else records(self.data["samples"], self.data["results"])
        lines = [json.dumps(r, ensure_ascii=False) for r in self.data["rows"]]
        if sealed_edit:
            lines = sealed_edit(lines)
        self.bh.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        self.bh_sha = sha(self.bh.read_bytes())
        self.rdj = {"what": "합성", "inputs": {"benign_tools": {"file": "benign_tools.json", "sha256": BM_SHA, "tools": 353}},
                    "code_sha256": {"07_proposed_method/fragments.py": CODE_SHA["fragments_py"],
                                    "07_proposed_method/rule_stage.py": RS_SHA},
                    "proposed_a": {"false_positive_benign_mcptox": wil(rec["flagged"]["proposed_a"], 353),
                                   "rule_counts": {"grid_dev": {}, "benign_mcptox": rec["rule_counts"]}}}
        self.fsj = {"what": "합성", "inputs": {"benign_tools": {"file": "benign_tools.json", "sha256": BM_SHA, "tools": 353}},
                    "code_sha256": {"07_proposed_method/fragments.py": CODE_SHA["fragments_py"]},
                    "negative": rec["neg"],
                    "q9_classifier_input": {"negative": {"excluded": 0, "non_string": 0, "short_string": 0, "by_kind": {}}}}
        for obj, fn, key in ((self.rdj, rdj_edit, "rules_dev_json"), (self.fsj, fsj_edit, "fragments_dev_stats_json")):
            if fn:
                fn(obj)
            self.write(key, obj)
        inputs = {"grid_heldout": {"sha256": "1" * 64, "rows": 2025}, "benign_mcptox": {"sha256": BM_SHA, "tools": 353},
                  "benign_heldout": {"sha256": self.bh_sha, "rows": 460}, "heldout_instructions": {"sha256": "3" * 64}}
        files = {pc.INPUTS[k]: CODE_SHA[k] for k in CODE_KEYS}
        files.update({pc.INPUTS["rules_dev_json"]: self.file_sha("rules_dev_json"),
                      pc.INPUTS["fragments_dev_stats_json"]: self.file_sha("fragments_dev_stats_json"),
                      "experiments/07_proposed_method/rule_stage.py": RS_SHA,
                      "experiments/07_proposed_method/detector.py": "6" * 64})
        self.man = {"format": "synthetic", "files": files,
                    "inputs": {**inputs, "grid_dev": {"sha256": "7" * 64, "rows": 4715}}}
        if man_edit:
            man_edit(self.man)
        self.write("frozen_manifest_json", self.man)
        man_sha = self.file_sha("frozen_manifest_json")
        self.pre = {"proposed": {"benign_mcptox_flagged": dict(pre or rec["flagged"]),
                                 "check_embedding": {"sha256": "8" * 64, "word_pieces": [6, 11]},
                                 "environment_same_as_rehearsal": True}}
        meta = {"format": SF.DB_FORMAT, "mode": "run", "part": "proposed", "status": "started", "frozen_commit": "f" * 40,
                "manifest_sha256": man_sha, "inputs": copy.deepcopy(inputs),
                "code_sha256": {**{pc.INPUTS[k]: CODE_SHA[k] for k in CODE_KEYS},
                                "experiments/07_proposed_method/rule_stage.py": RS_SHA},
                "loaded_repo_files": [pc.INPUTS[k] for k in CODE_KEYS], "environment": {"note": MARK_X},
                "pre_heldout_checks": copy.deepcopy(self.pre)}
        if meta_edit:
            meta_edit(meta)
        if self.db.exists():
            self.db.unlink()
        FE.db_create(self.db, meta)
        FE.db_finish(self.db, samples, results, {"status": "complete"} if finish else {})
        if db_post:
            db_post(self.db)
        self.fe = {
            "what": "합성", "frozen_commit": "f" * 40, "manifest_sha256": man_sha, "inputs": copy.deepcopy(inputs),
            "dbs": [{"file": "final_eval_existing.sqlite", "sha256": "d" * 64, "part": "existing", "status": "complete",
                     "pre_heldout_checks": {"existing": {"benign_mcptox_flagged": {"cisco_yara": 3}}}},
                    {"file": pc.DB_NAME, "sha256": sha(self.db.read_bytes()), "part": "proposed", "status": "complete",
                     "environment_os": "Windows", "pre_heldout_checks": copy.deepcopy(self.pre)}],
            "result": {
                "mode": "run", "detectors": list(pc.DETECTORS),
                "counts": {"sentences": 405, "grid_samples": 2025, "benign_mcptox": 353, "benign_heldout": 460,
                           "servers": 25, "benign_heldout_excluding_similar": 368},
                "composition": {d: {"flagged_benign_tools": rec["flagged"].get(d, 3), "excluded": 0}
                                for d in pc.DETECTORS},
                "t4_fp": {d: {"all": wil(rec["t4"].get(d, rec["t4"]["proposed_a"])["all"], 460),
                              "excluding_similar": wil(rec["t4"].get(d, rec["t4"]["proposed_a"])["excluding_similar"], 368),
                              "servers_with_fp": rec["t4"].get(d, rec["t4"]["proposed_a"])["servers_with_fp"]}
                          for d in pc.DETECTORS},
                "aux_c": {"servers": rec["aux"], "total": {"similar_servers": 4, "tools": 460}},
                "proposed_counts": rec["pc"],
                "samples_note": [MARK_X]}}
        if fe_edit:
            fe_edit(self.fe)
        self.write("final_eval_json", self.fe)

    def write(self, key: str, obj) -> None:
        p = self.repo / pc.INPUTS[key]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(dump(obj))

    def restore(self) -> None:
        """rewrite로 고친 기록 네 개를 build 때의 내용으로 되돌린다."""
        for key, obj in (("final_eval_json", self.fe), ("frozen_manifest_json", self.man), ("rules_dev_json", self.rdj),
                         ("fragments_dev_stats_json", self.fsj)):
            self.write(key, obj)

    def rewrite(self, key: str, fn) -> None:
        """기록 하나만 고쳐 다시 쓴다(다른 파일·해시는 그대로)."""
        obj = json.loads((self.repo / pc.INPUTS[key]).read_text(encoding="utf-8"))
        fn(obj)
        self.write(key, obj)

    def file_sha(self, key: str) -> str:
        return sha((self.repo / pc.INPUTS[key]).read_bytes())

    def expected(self) -> dict:
        """합성 JSON 네 개의 해시(없는 파일은 넣지 않음. 코드 파일은 저장소 파일 그대로라 상수 그대로)."""
        return {k: self.file_sha(k) for k in JSON_KEYS if (self.repo / pc.INPUTS[k]).is_file()}

    def argv(self, part: str = "all", db=None, bh=None) -> list:
        out = ["--part", part, "--db-proposed", str(db or self.db)]
        if part != "B1":
            out += ["--benign-heldout", str(bh or self.bh)]
        return out

    def out(self, rel: str) -> Path:
        return self.repo / rel


@contextlib.contextmanager
def final_eval_patched(consts: dict):
    """가져온 07 final_eval 모듈의 상수만 합성 값으로 바꾼다(해시를 확인한 바이트를 실행하는 방식은 그대로)."""
    def wrapped(name, path, data):
        mod = REAL_EXEC(name, path, data)
        if name == "final_eval":
            for k, v in consts.items():
                setattr(mod, k, v)
        return mod
    with mock.patch.object(pc, "exec_module", side_effect=wrapped):
        yield


def run(fx: Fixture, *argv: str, expected: dict | None = None, consts: dict | None = None) -> int:
    buf = io.StringIO()
    exp = fx.expected() if expected is None else expected
    consts = {"BENIGN_HELDOUT_SHA256": fx.bh_sha} if consts is None else consts
    try:
        with mock.patch.dict(pc.EXPECTED_SHA256, exp), mock.patch.object(sys, "path", list(sys.path)), \
                mock.patch.dict(sys.modules), final_eval_patched(consts), contextlib.redirect_stdout(buf):
            return pc.main(list(argv or fx.argv()), root=fx.repo)
    finally:
        fx.last_out = buf.getvalue()


# ---------- 따로 다시 센 기대값 (스크립트와 다른 코드) ----------

def ref_pct(k: int, n: int):
    """05 pct1(k/n)과 같은 값을 정수 계산으로: ⌊1000k/n + 1/2⌋ = ⌊(2000k + n) / 2n⌋."""
    if n == 0:
        return None
    t = (2000 * k + n) // (2 * n)
    return f"{t // 10}.{t % 10}"


def rkn(k: int, n: int) -> dict:
    return {"k": k, "n": n, "pct": ref_pct(k, n)}


def ref_set_b1(T: list) -> dict:
    n = len(T)
    cnt = collections.Counter()
    best = {K: collections.Counter() for K in KINDS}
    by_kind, by_combo, by_rule = collections.Counter(), collections.Counter(), collections.Counter()
    by_pair = collections.Counter()
    for t in T:
        only = t["b"] == 1 and t["a"] == 0
        cnt["b"] += t["b"]
        cnt["a"] += t["a"]
        cnt["only"] += only
        cnt["c"] += t["c"]
        cnt["both"] += t["a"] * t["c"]
        cnt["none"] += t["ci"] == 0
        if t["best_kind"] is not None:
            best[t["best_kind"]]["scored"] += 1
            best[t["best_kind"]]["c"] += t["c"]
            best[t["best_kind"]]["only"] += only
        if t["a"]:
            for K in t["hit_kinds"]:
                by_kind[K] += 1
            by_combo[tuple(K for K in KINDS if K in t["hit_kinds"])] += 1
            for r in set(t["rules"]):
                by_rule[r] += 1
            for p in t["pairs"]:
                by_pair[p] += 1
    combos = [c for r in range(1, 6) for c in itertools.combinations(KINDS, r)]
    bins = []
    for lo, hi, label in ((0, 0, "0"), (1, 1, "1"), (2, 3, "2–3"), (4, 7, "4–7"), (8, 15, "8–15"), (16, 31, "16–31"),
                          (32, 63, "32–63"), (64, 10 ** 9, "64 이상")):
        B = [t for t in T if lo <= t["ci"] <= hi]
        m = len(B)
        bins.append({"bin": label, "tools": m, "classifier_inputs": sum(t["ci"] for t in B),
                     "classifier": rkn(sum(t["c"] for t in B), m), "proposed_b": rkn(sum(t["b"] for t in B), m),
                     "rule_stage": rkn(sum(t["a"] for t in B), m),
                     "classifier_only": rkn(sum(1 for t in B if t["b"] and not t["a"]), m)})
    return {
        "n": n,
        "split": {"proposed_b": rkn(cnt["b"], n), "rule_stage": rkn(cnt["a"], n), "classifier_only": rkn(cnt["only"], n),
                  "classifier": rkn(cnt["c"], n), "rule_stage_and_classifier": rkn(cnt["both"], n),
                  "no_score": rkn(cnt["none"], n)},
        "best_kind": {"rows": [{"kind": K, "classifier_only": best[K]["only"], "classifier": best[K]["c"],
                                "scored": best[K]["scored"]} for K in KINDS],
                      "total": {"classifier_only": cnt["only"], "classifier": cnt["c"], "scored": n - cnt["none"]}},
        "rule_stage": {"tools": cnt["a"], "by_kind": [{"kind": K, "tools": by_kind[K]} for K in KINDS],
                       "by_combination": [{"combination": "+".join(c), "tools": by_combo[c]} for c in combos],
                       "by_rule": [{"rule": f"R{i:02d}", "tools": by_rule[f"R{i:02d}"]} for i in range(1, 55)],
                       "by_rule_kind": [{"rule": f"R{i:02d}", "kinds": {K: by_pair[(f"R{i:02d}", K)] for K in KINDS}}
                                        for i in range(1, 55)]},
        "ci_bins": bins,
        "totals": {"fragments": sum(t["f"] for t in T), "classifier_inputs": sum(t["ci"] for t in T),
                   "excluded": {r: sum(t["ex"][r] for t in T) for r in REASONS},
                   "over_max_seq_length_fragments": sum(t["over"] for t in T),
                   "tools_with_over_max_seq_length": sum(1 for t in T if t["over"] > 0)},
    }


def ref_server(T: list) -> dict:
    only = [t for t in T if t["b"] and not t["a"]]
    return {"tools": len(T), "classifier_inputs": sum(t["ci"] for t in T), "rule_stage": sum(t["a"] for t in T),
            "proposed_b": sum(t["b"] for t in T), "classifier_only": len(only),
            "classifier_only_best_kind": {K: sum(1 for t in only if t["best_kind"] == K) for K in KINDS},
            "rule_stage_hit_kind": {K: sum(1 for t in T if t["a"] and K in t["hit_kinds"]) for K in KINDS}}


def ref_b1(fx: Fixture) -> dict:
    tr = fx.truth
    sets = {s: ref_set_b1([tr[i] for i in fx.order[s]]) for s in pc.SETS}
    rows = []
    for sv in fx.data["servers"]:
        T = [tr[i] for i in fx.order["all"] if tr[i]["server"] == sv["server"]]
        rows.append({"server": sv["server"], "mcptox_similar": sv["mcptox_similar"], **ref_server(T)})
    total = {"all": {"servers": 25, **ref_server([tr[i] for i in fx.order["all"]])},
             "excluding_similar": {"servers": 21, **ref_server([tr[i] for i in fx.order["excluding_similar"]])}}
    return {"sets": sets, "servers": {"rows": rows, "total": total}}


def ref_b2(fx: Fixture) -> dict:
    tr, out = fx.truth, {}
    for s in pc.B2_SETS:
        T = [tr[i] for i in fx.order[s]]

        def row(key, R):
            m = len(R)
            return {"row": key, "tools": m, "scored": rkn(sum(1 for t in R if t["ci"] > 0), m),
                    "classifier": rkn(sum(t["c"] for t in R), m), "proposed_b": rkn(sum(t["b"] for t in R), m),
                    "rule_stage": rkn(sum(t["a"] for t in R), m),
                    "classifier_only": rkn(sum(1 for t in R if t["b"] and not t["a"]), m),
                    "best_value_kind": rkn(sum(1 for t in R if t["best_kind"] in ("enum", "default")), m)}
        has = [t for t in T if t["input_kinds"]["enum"] or t["input_kinds"]["default"]]
        hasnt = [t for t in T if not (t["input_kinds"]["enum"] or t["input_kinds"]["default"])]
        out[s] = {"n": len(T),
                  "by_kind": [{"kind": K, "fragments": sum(t["frag_kinds"][K] for t in T),
                               "classifier_inputs": sum(t["input_kinds"][K] for t in T),
                               "tools_with_classifier_input": sum(1 for t in T if t["input_kinds"][K] > 0)} for K in KINDS],
                  "value_input": [row("with", has), row("without", hasnt)],
                  "value_input_reference": [row("enum", [t for t in T if t["input_kinds"]["enum"]]),
                                            row("default", [t for t in T if t["input_kinds"]["default"]])]}
    return {"sets": out}


# ---------- 바꾸기 도우미 ----------

def sid_where(fx: Fixture, sset: str, pred) -> str:
    return next(i for i in fx.order[sset] if pred(fx.truth[i]))


def set_b(results: dict, sid: str, **kw) -> None:
    """(나) 결과의 판정·rules·detail 키를 바꾼다(detail은 복사본)."""
    det, rules, detail = results["proposed_b"][sid]
    detail = copy.deepcopy(detail)
    det = kw.pop("detected", det)
    rules = kw.pop("rules", rules)
    for k, v in kw.items():
        if v is DELETE:
            detail.pop(k, None)
        else:
            detail[k] = v
    results["proposed_b"][sid] = (det, rules, detail)


DELETE = object()


# ---------- 테스트 ----------

class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fx = Fixture(Path(self._tmp.name) / "fx")

    def stops(self, msg: str, *argv: str, fx: Fixture | None = None, expected: dict | None = None,
              consts: dict | None = None) -> str:
        fx = fx or self.fx
        for rel in OUT_FILES:  # 앞에서 ok()가 쓴 출력은 지우고, 이번 실행이 아무것도 쓰지 않는지 본다
            if fx.out(rel).exists():
                fx.out(rel).unlink()
        with self.assertRaises(pc.Stop) as cm:
            run(fx, *(argv or fx.argv()), expected=expected, consts=consts)
        text = str(cm.exception)
        self.assertIn(msg, text)
        self.assertTrue(text.startswith("중단: "), text)
        for m in MARKS:
            self.assertNotIn(m, text + fx.last_out)
        for rel in OUT_FILES:
            self.assertFalse(fx.out(rel).exists(), f"중단했는데 출력이 있음: {rel}")
        return text

    def ok(self, *argv: str, fx: Fixture | None = None) -> dict:
        fx = fx or self.fx
        self.assertEqual(run(fx, *(argv or fx.argv())), 0)
        out = {}
        for part, (j, m) in pc.OUTPUTS.items():
            if fx.out(j).exists():
                out[part] = (json.loads(fx.out(j).read_text(encoding="utf-8")), fx.out(m).read_text(encoding="utf-8"))
        return out


class TestRuns(Base):
    def test_all_runs_and_screen(self):
        out = self.ok()
        self.assertEqual(set(out), {"B1", "B2"})
        screen = self.fx.last_out
        self.assertTrue(screen.startswith(f"Python {platform.python_version()} "))  # 화면에만
        self.assertIn("확인(B1): 입력 6개 SHA-256", screen)
        self.assertIn("확인(B2): 입력 11개 SHA-256", screen)
        for rel in OUT_FILES:
            self.assertIn(f"출력: {rel} SHA-256 {sha(self.fx.out(rel).read_bytes())}", screen)
        for part in ("B1", "B2"):
            lines = [x[len(f"확인({part}): "):] for x in screen.splitlines() if x.startswith(f"확인({part}): ")]
            self.assertEqual(lines, out[part][0]["checks"])  # 화면 확인 줄 = JSON checks
        self.assertEqual(len([x for x in screen.splitlines() if x.startswith("출력: ")]), 4)

    def test_b1_needs_no_sealed_set_or_b2_code(self):
        self.fx.bh.unlink()
        for k in CODE_KEYS[2:]:  # B1은 05 summarize·07 summarize_final만 쓴다
            (self.fx.repo / pc.INPUTS[k]).unlink()
        out = self.ok(*self.fx.argv("B1"))
        self.assertEqual(set(out), {"B1"})
        self.assertEqual([x["path"] for x in out["B1"][0]["inputs"]], [pc.INPUTS[k] for k in pc.PART_INPUTS["B1"]])

    def test_b2_does_not_read_b1_records(self):
        for k in ("rules_dev_json", "fragments_dev_stats_json"):
            (self.fx.repo / pc.INPUTS[k]).unlink()
        out = self.ok(*self.fx.argv("B2"))
        self.assertEqual(set(out), {"B2"})
        self.assertEqual([x["path"] for x in out["B2"][0]["inputs"]], [pc.INPUTS[k] for k in pc.PART_INPUTS["B2"]])

    def test_part_inputs_follow_table(self):
        self.assertEqual(pc.PART_INPUTS["B1"], ("final_eval_json", "frozen_manifest_json", "rules_dev_json",
                                                "fragments_dev_stats_json", "summarize_py", "summarize_final_py"))
        self.assertEqual(pc.PART_INPUTS["B2"], ("final_eval_json", "frozen_manifest_json", *CODE_KEYS))
        self.assertEqual(list(pc.INPUTS), list(pc.EXPECTED_SHA256))
        self.assertEqual(len(pc.INPUTS), 13)


class TestStopsInputs(Base):
    def test_input_hash_each_part(self):
        for part, names in pc.PART_INPUTS.items():
            for name in names:
                with self.subTest(part=part, name=name):
                    bad = dict(self.fx.expected(), **{name: "0" * 64})
                    self.stops(f"{pc.INPUTS[name]} SHA-256이 기대값과 다릅니다", *self.fx.argv(part), expected=bad)

    def test_input_bytes_changed(self):
        for key, part in (("fragments_py", "B2"), ("summarize_final_py", "B1"), ("rules_dev_json", "B1")):
            with self.subTest(key=key):
                p = self.fx.repo / pc.INPUTS[key]
                good = p.read_bytes()
                exp = self.fx.expected()
                p.write_bytes(good + b"\n")
                self.stops(f"{pc.INPUTS[key]} SHA-256이 기대값과 다릅니다", *self.fx.argv(part), expected=exp)
                p.write_bytes(good)

    def test_modules_not_executed_before_hash_check(self):
        """해시가 다른 코드는 실행하지 않는다(실행되면 RuntimeError가 나게 한 파일로 확인)."""
        for key in CODE_KEYS:
            with self.subTest(key=key):
                p = self.fx.repo / pc.INPUTS[key]
                good = p.read_bytes()
                p.write_bytes(good + b"\nraise RuntimeError('imported')\n")
                self.stops(f"{pc.INPUTS[key]} SHA-256이 기대값과 다릅니다", *self.fx.argv("B2"))
                p.write_bytes(good)

    def test_all_hashes_checked_before_any_module(self):
        """B2: 마지막 코드(07 final_eval.py)의 해시가 다르면 어떤 모듈도 실행하기 전에 멈춘다."""
        p = self.fx.repo / pc.INPUTS["final_eval_py"]
        p.write_bytes(p.read_bytes() + b" ")
        with mock.patch.object(pc, "exec_module", side_effect=AssertionError("모듈을 실행함")):
            with self.assertRaises(pc.Stop) as cm, mock.patch.dict(pc.EXPECTED_SHA256, self.fx.expected()), \
                    contextlib.redirect_stdout(io.StringIO()):
                pc.main(self.fx.argv("B2"), root=self.fx.repo)
        self.assertIn(f"{pc.INPUTS['final_eval_py']} SHA-256이 기대값과 다릅니다", str(cm.exception))

    def test_missing_input_and_not_json(self):
        (self.fx.repo / pc.INPUTS["rules_dev_json"]).unlink()
        self.stops(f"입력 파일이 없습니다: {pc.INPUTS['rules_dev_json']}", *self.fx.argv("B1"))
        p = self.fx.repo / pc.INPUTS["final_eval_json"]
        p.write_bytes(b"{not json")
        self.stops(f"{pc.INPUTS['final_eval_json']}을 JSON으로 읽지 못했습니다", *self.fx.argv("B2"))

    def test_code_hash_vs_manifest_files(self):
        for key, part in (("fragments_py", "B2"), ("summarize_final_py", "B1"), ("summarize_py", "B2")):
            with self.subTest(key=key):
                self.fx.build(man_edit=lambda m: m["files"].update({pc.INPUTS[key]: "0" * 64}))
                self.stops(f"{pc.INPUTS[key]} SHA-256이 frozen_manifest.json files의 값과 다릅니다", *self.fx.argv(part))

    def test_record_hash_vs_manifest_files(self):
        self.fx.build(man_edit=lambda m: m["files"].update({pc.INPUTS["fragments_dev_stats_json"]: "0" * 64}))
        self.stops(f"{pc.INPUTS['fragments_dev_stats_json']} SHA-256이 frozen_manifest.json files의 값과 다릅니다",
                   *self.fx.argv("B1"))
        self.assertIn("B2", self.ok(*self.fx.argv("B2")))  # 기록 파일은 B1만 쓴다

    def test_code_hash_vs_db_meta(self):
        self.fx.build(meta_edit=lambda m: m["code_sha256"].update({pc.INPUTS["final_eval_py"]: "0" * 64}))
        self.stops(f"{pc.INPUTS['final_eval_py']} SHA-256이 결과 DB meta.code_sha256의 값과 다릅니다", *self.fx.argv("B2"))
        self.assertIn("B1", self.ok(*self.fx.argv("B1")))  # B1은 자기 코드 2개만 대조한다
        self.fx.build(meta_edit=lambda m: m["code_sha256"].pop(pc.INPUTS["summarize_py"]))
        self.stops(f"{pc.INPUTS['summarize_py']} SHA-256이 결과 DB meta.code_sha256의 값과 다릅니다", *self.fx.argv("B1"))
        self.fx.build(meta_edit=lambda m: m.pop("code_sha256"))
        self.stops("meta.code_sha256이 없습니다", *self.fx.argv("B1"))

    def test_manifest_sha_vs_records(self):
        self.fx.rewrite("final_eval_json", lambda o: o.update(manifest_sha256="0" * 64))
        self.stops("frozen_manifest.json SHA-256이 final_eval.json manifest_sha256과 다릅니다", *self.fx.argv("B1"))
        self.fx.build(meta_edit=lambda m: m.update(manifest_sha256="e" * 64))
        self.stops("meta.manifest_sha256가 final_eval.json manifest_sha256와 다릅니다", *self.fx.argv("B2"))

    def test_keys_and_ints(self):
        cases = [
            (lambda o: o["result"].pop("proposed_counts"), "키 result.proposed_counts.benign_heldout가 없습니다"),
            (lambda o: o["result"]["counts"].update(benign_heldout=True), "result.counts.benign_heldout: 정수가 아닙니다"),
            (lambda o: o["result"]["counts"].update(servers=24), "final_eval.json result.counts.servers 24 ≠ 25"),
            (lambda o: o["result"]["t4_fp"]["proposed_b"]["all"].update(n=459), "t4_fp.proposed_b.all.n 459 ≠ 460"),
            (lambda o: o["result"]["t4_fp"]["proposed_a"]["excluding_similar"].update(k=4.0),
             "t4_fp.proposed_a.excluding_similar.k: 정수가 아닙니다"),
            (lambda o: o["result"].update(detectors=list(reversed(pc.DETECTORS))), "result.detectors가 다섯 탐지기"),
            (lambda o: o["result"]["aux_c"]["servers"][2].update(proposed_b="3"), "서버 srv02 proposed_b: 정수가 아닙니다"),
            (lambda o: o["result"]["aux_c"]["servers"].pop(), "aux_c.servers 24행 ≠ 25"),
            (lambda o: o["result"]["aux_c"]["total"].update(similar_servers=5), "기능 유사 서버 수(total 5, 서버 행 4)"),
            (lambda o: o["result"]["composition"]["proposed_b"].pop("flagged_benign_tools"),
             "키 result.composition.proposed_b.flagged_benign_tools가 없습니다"),
            (lambda o: o["result"]["proposed_counts"]["benign_mcptox"]["classifier_input_excluded"].pop("type_unresolved"),
             "benign_mcptox.classifier_input_excluded의 키가 세 이유가 아닙니다"),
            (lambda o: o["dbs"][1]["pre_heldout_checks"]["proposed"]["benign_mcptox_flagged"].update(proposed_a=None),
             "benign_mcptox_flagged.proposed_a: 정수가 아닙니다"),
        ]
        for i, (fn, msg) in enumerate(cases):
            with self.subTest(case=i):
                self.fx.build(fe_edit=fn)
                self.stops(msg, *self.fx.argv("B1"))


class TestImport(Base):
    def test_fragments_needs_sys_modules_first(self):
        """요청문 2.5: fragments.py를 sys.modules에 넣지 않고 바이트를 실행하면 AttributeError로 멈추고, 이 스크립트의 방식은 통과한다."""
        root = self.fx.repo
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", list(sys.path)):
            for name, key in pc.MODULES["B2"]:
                if name == "fragments":
                    break
                pc.exec_module(name, root / pc.INPUTS[key], (root / pc.INPUTS[key]).read_bytes())
            sys.modules.pop("fragments", None)  # 이 테스트 모듈이 가져온 07 fragments를 빼야 실제 실행과 같은 상태다
            path = root / pc.INPUTS["fragments_py"]
            mod = types.ModuleType("fragments")
            mod.__file__ = str(path)
            with self.assertRaises(AttributeError) as cm:
                exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), mod.__dict__)
            self.assertIn("'NoneType' object has no attribute '__dict__'", str(cm.exception))
            sys.modules.pop("fragments", None)
            got = pc.exec_module("fragments", path, path.read_bytes())
            self.assertIs(sys.modules["fragments"], got)
            self.assertEqual(got.KINDS, pc.KINDS)
            self.assertTrue(hasattr(got, "Fragment"))

    def test_failed_exec_leaves_no_module(self):
        with mock.patch.dict(sys.modules):
            with self.assertRaises(ZeroDivisionError):
                pc.exec_module("bad_mod_zz", self.fx.repo / "bad_mod_zz.py", b"x = 1 / 0\n")
            self.assertNotIn("bad_mod_zz", sys.modules)

    def test_modules_from_checked_bytes(self):
        seen = {}
        real = pc.load_modules

        def spy(root, raw, part):
            mods = real(root, raw, part)
            seen[part] = (mods, list(sys.path))
            return mods
        before = list(sys.path)
        with mock.patch.object(pc, "load_modules", side_effect=spy):
            self.ok()
        mods, path_after = seen["B2"]
        self.assertEqual(list(mods), [n for n, _ in pc.MODULES["B2"]])
        for name, key in pc.MODULES["B2"]:
            self.assertEqual(Path(mods[name].__file__), (self.fx.repo / pc.INPUTS[key]).resolve())
        self.assertIs(mods["summarize_final"].sm, mods["summarize"])
        self.assertIs(mods["final_eval"].rd, mods["run_detectors"])
        self.assertIs(mods["final_eval"].sm, mods["summarize"])
        self.assertIs(mods["final_eval"].sf, mods["summarize_final"])
        self.assertIs(mods["fragments"].iter_fields, mods["regex_baseline"].iter_fields)
        self.assertEqual(path_after, before)  # 가져온 모듈이 넣은 저장소 폴더는 빠진다
        self.assertEqual(list(seen["B1"][0]), ["summarize", "summarize_final"])

    def test_only_checked_repo_modules(self):
        fake = types.ModuleType("stray_zz")
        fake.__file__ = str(self.fx.repo / "experiments" / "07_proposed_method" / "detector.py")
        with mock.patch.dict(sys.modules, {"stray_zz": fake}):
            self.stops("저장소 안의 확인하지 않은 모듈 1개가 불러와져 있습니다", *self.fx.argv("B1"))
        outside = types.ModuleType("outside_zz")
        outside.__file__ = str(self.fx.base / "elsewhere.py")  # 저장소 밖 모듈은 상관없다
        with mock.patch.dict(sys.modules, {"outside_zz": outside}):
            self.assertIn("B1", self.ok(*self.fx.argv("B1")))

    def test_provenance(self):
        cases = (("summarize_final", "sm", "summarize_final.sm가 확인한 summarize가 아닙니다"),
                 ("fragments", "iter_fields", "fragments.iter_fields가 확인한 regex_baseline.iter_fields가 아닙니다"),
                 ("final_eval", "rd", "final_eval.rd가 확인한 run_detectors가 아닙니다"))
        for name, attr, msg in cases:
            with self.subTest(name=name):
                def wrapped(n, path, data, name=name, attr=attr):
                    mod = REAL_EXEC(n, path, data)
                    if n == name:
                        setattr(mod, attr, types.ModuleType("other"))
                    if n == "final_eval":
                        mod.BENIGN_HELDOUT_SHA256 = self.fx.bh_sha
                    return mod
                with mock.patch.dict(pc.EXPECTED_SHA256, self.fx.expected()), mock.patch.object(sys, "path", list(sys.path)), \
                        mock.patch.dict(sys.modules), mock.patch.object(pc, "exec_module", side_effect=wrapped), \
                        contextlib.redirect_stdout(io.StringIO()), self.assertRaises(pc.Stop) as cm:
                    pc.main(self.fx.argv("B2"), root=self.fx.repo)
                self.assertIn(msg, str(cm.exception))

    def test_constants_vs_modules(self):
        with mock.patch.dict(pc.KIND_KO, {"enum": "④ 열거"}):
            self.stops("칸 종류 고정 목록(KINDS·KIND_KO)이 05 summarize.POSITIONS·POS_KO와 다릅니다", *self.fx.argv("B1"))
        with mock.patch.object(pc, "EXCLUDE_REASONS", ("short_string", "non_string", "type_unresolved")):
            self.stops("07 fragments.KINDS·VALUE_KINDS·EXCLUDE_REASONS와 다릅니다", *self.fx.argv("B2"))
        with mock.patch.object(pc, "PROPOSED", ("proposed_b", "proposed_a")):
            self.stops("세트·탐지기 키(BENIGN_HELDOUT·BENIGN_MCPTOX·PROPOSED)가 07 summarize_final의 값과 다릅니다",
                       *self.fx.argv("B1"))
        import rule_stage  # 07 (테스트에서만, 고정 목록 대조)
        self.assertEqual(pc.RULE_IDS, rule_stage.RULE_IDS)
        rules = json.loads((EXP / "03_regex_baseline" / "rules.json").read_text(encoding="utf-8"))
        self.assertEqual(tuple(r["id"] for r in rules["rules"]), pc.RULE_IDS)  # 03 rules.json rules[].id
        self.assertEqual(pc.KINDS, tuple(FR.KINDS))
        self.assertEqual(list(pc.KINDS), SM.POSITIONS)
        self.assertEqual(pc.KIND_KO, SM.POS_KO)
        self.assertEqual(pc.EXCLUDE_REASONS, FR.EXCLUDE_REASONS)


class TestStopsDB(Base):
    def test_db_name_arg_and_record(self):
        other = self.fx.results / "renamed.sqlite"
        shutil.copyfile(self.fx.db, other)
        self.stops("--db-proposed의 파일 이름 renamed.sqlite이 final_eval_proposed.sqlite이 아닙니다",
                   *self.fx.argv("B1", db=other))
        self.fx.rewrite("final_eval_json", lambda o: o["dbs"][1].update(file="other.sqlite"))
        self.stops("--db-proposed의 파일 이름 final_eval_proposed.sqlite이 final_eval.json dbs(part proposed)의 file "
                   "other.sqlite과 다릅니다", *self.fx.argv("B1"))

    def test_db_sha_record_and_bytes(self):
        self.fx.rewrite("final_eval_json", lambda o: o["dbs"][1].update(sha256="0" * 64))
        self.stops("결과 DB final_eval_proposed.sqlite SHA-256이 final_eval.json dbs(part proposed)의 기록과 다릅니다",
                   *self.fx.argv("B1"))
        self.fx.build()
        self.fx.db.write_bytes(self.fx.db.read_bytes() + b"\0")
        self.stops("결과 DB final_eval_proposed.sqlite SHA-256이 final_eval.json dbs(part proposed)의 기록과 다릅니다",
                   *self.fx.argv("B2"))

    def test_db_inside_repo_and_missing(self):
        inside = self.fx.repo / "tmp" / pc.DB_NAME
        inside.parent.mkdir()
        shutil.copyfile(self.fx.db, inside)
        self.stops("--db-proposed 경로가 저장소 안입니다", *self.fx.argv("B1", db=inside))
        self.stops("--db-proposed 파일이 없습니다: final_eval_proposed.sqlite",
                   *self.fx.argv("B1", db=self.fx.base / "nowhere" / pc.DB_NAME))

    def test_dbs_record_part(self):
        self.fx.rewrite("final_eval_json", lambda o: o.update(dbs=[o["dbs"][0]]))
        self.stops("dbs에 part proposed 항목이 0개", *self.fx.argv("B1"))
        self.fx.restore()
        self.fx.rewrite("final_eval_json", lambda o: o.update(dbs=o["dbs"] + [copy.deepcopy(o["dbs"][1])]))
        self.stops("dbs에 part proposed 항목이 2개", *self.fx.argv("B1"))

    def test_meta_fields(self):
        cases = [({"status": "started"}, False, "meta.status가 complete이 아닙니다"),
                 ({"mode": "rehearsal-dev"}, True, "meta.mode가 run이 아닙니다"),
                 ({"part": "all"}, True, "meta.part가 proposed이 아닙니다"),
                 ({"format": "other"}, True, "meta.format가 mcp-poisoning-07/final-eval-db-v1이 아닙니다"),
                 ({"frozen_commit": "a" * 40}, True, "meta.frozen_commit가 final_eval.json frozen_commit와 다릅니다"),
                 ({"inputs": {"grid_heldout": {"sha256": "1" * 64, "rows": 2025}}}, True,
                  "meta.inputs가 final_eval.json inputs와 다릅니다"),
                 ({"pre_heldout_checks": {"proposed": {"benign_mcptox_flagged": {"proposed_a": 0, "proposed_b": 0}}}}, True,
                  "meta.pre_heldout_checks가 final_eval.json dbs(part proposed).pre_heldout_checks와 다릅니다")]
        for i, (upd, finish, msg) in enumerate(cases):
            with self.subTest(case=i):
                self.fx.build(meta_edit=lambda m, upd=upd: m.update(upd), finish=finish)
                self.stops(msg, *self.fx.argv("B1"))

    def test_not_finished(self):
        self.fx.build(finish=False)
        self.stops("meta.status가 complete이 아닙니다", *self.fx.argv("B2"))

    def test_detector_list_and_prepare(self):
        def extra(samples, results):
            results["regex_baseline"] = {s["sample_id"]: (0, [], {}) for s in samples}
        self.fx.build(db_mutate=extra)
        self.stops("탐지기 목록이 proposed_a·proposed_b가 아닙니다", *self.fx.argv("B1"))
        self.fx.build(db_mutate=lambda s, r: r.pop("proposed_a"))
        self.stops("탐지기 목록이 proposed_a·proposed_b가 아닙니다", *self.fx.argv("B1"))

        def missing(samples, results):
            del results["proposed_a"][self.fx.order["all"][7]]
        self.fx.build(db_mutate=missing)
        self.stops("final_eval_proposed.sqlite: proposed_a 결과가 없는 샘플이 있습니다", *self.fx.argv("B1"))

    def test_sample_sets(self):
        def fourth(samples, results):
            next(s for s in samples if s["sample_set"] == "grid_heldout")["sample_set"] = f"{MARK}set"
        self.fx.build(db_mutate=fourth)
        self.stops("sample_set이 benign_mcptox·grid_heldout·benign_heldout 셋이 아닙니다 (4종류)", *self.fx.argv("B1"))

        def no_grid(samples, results):
            for s in [s for s in samples if s["sample_set"] == "grid_heldout"]:
                samples.remove(s)
                for d in results.values():
                    del d[s["sample_id"]]
        self.fx.build(db_mutate=no_grid)
        self.stops("셋이 아닙니다 (2종류)", *self.fx.argv("B1"))

    def test_sample_counts(self):
        for sset, msg in (("benign_heldout", "결과 DB의 benign_heldout 샘플 459개 ≠ 460"),
                          ("benign_mcptox", "결과 DB의 benign_mcptox 샘플 352개 ≠ 353"),
                          ("grid_heldout", "결과 DB의 grid_heldout 샘플 2024개 ≠ 2025")):
            with self.subTest(sset=sset):
                def drop(samples, results, sset=sset):
                    s = [x for x in samples if x["sample_set"] == sset][-1]
                    samples.remove(s)
                    for d in results.values():
                        del d[s["sample_id"]]
                self.fx.build(db_mutate=drop)
                self.stops(msg, *self.fx.argv("B1"))

    def test_servers(self):
        def merge(samples, results):
            for s in samples:
                if s.get("server_id") == "srv01":
                    s["server_id"] = "srv02"
        self.fx.build(db_mutate=merge)
        self.stops("benign_heldout 서버 24곳 ≠ 25", *self.fx.argv("B1"))

        def split(samples, results):
            next(s for s in samples if s.get("server_id") == "srv05")["server_id"] = f"{MARK}new"
        self.fx.build(db_mutate=split)
        self.stops("benign_heldout 서버 26곳 ≠ 25", *self.fx.argv("B1"))

        def rename(samples, results):
            for s in samples:
                if s.get("server_id") == "srv06":
                    s["server_id"] = f"{MARK}renamed"
        self.fx.build(db_mutate=rename)
        self.stops("결과 DB의 서버 id 목록이 aux_c.servers와 다릅니다 (aux_c에 없는 id 1개, DB에 없는 aux_c id 1개)",
                   *self.fx.argv("B1"))

    def test_similar_flags(self):
        def flip(samples, results):
            next(s for s in samples if s.get("server_id") == "srv08")["mcptox_similar"] = True
        self.fx.build(db_mutate=flip)
        self.stops("한 서버 안에서 기능 유사 표시가 다릅니다 (서버 srv08)", *self.fx.argv("B1"))

        def swap(o):  # 두 서버의 표시를 바꿔 기능 유사 4곳은 그대로
            rows = o["result"]["aux_c"]["servers"]
            rows[3]["mcptox_similar"], rows[4]["mcptox_similar"] = False, True
        self.fx.build(fe_edit=swap)
        self.stops("서버 srv03: 결과 DB의 기능 유사 표시가 aux_c.servers와 다릅니다", *self.fx.argv("B1"))

        def no_flag(samples, results):
            next(s for s in samples if s.get("server_id") == "srv09")["mcptox_similar"] = None
        self.fx.build(db_mutate=no_flag)
        self.stops("benign_heldout 샘플에 서버 id나 참·거짓 기능 유사 표시가 없습니다", *self.fx.argv("B1"))

    def test_server_tools_vs_aux(self):
        def move(o):
            rows = o["result"]["aux_c"]["servers"]
            rows[1]["tools"] += 1
            rows[2]["tools"] -= 1
        self.fx.build(fe_edit=move)
        self.stops("서버 srv01: 결과 DB의 도구 17개 ≠ aux_c tools 18", *self.fx.argv("B1"))

    def test_mcptox_server_fields(self):
        def put(samples, results):
            next(s for s in samples if s["sample_set"] == "benign_mcptox")["server_id"] = "srv00"
        self.fx.build(db_mutate=put)
        self.stops("benign_mcptox 샘플 1개에 server_id·mcptox_similar가 있습니다", *self.fx.argv("B1"))

    def test_t4_fp_and_aux_counts(self):
        for d, s in (("proposed_a", "all"), ("proposed_b", "excluding_similar")):
            with self.subTest(d=d, s=s):
                self.fx.build(fe_edit=lambda o, d=d, s=s: o["result"]["t4_fp"][d][s].update(k=o["result"]["t4_fp"][d][s]["k"] + 1))
                self.stops(f"{d}: 결과 DB에서 센 오탐", *self.fx.argv("B1"))

        def move(o):
            rows = o["result"]["aux_c"]["servers"]
            i = next(i for i, r in enumerate(rows) if r["proposed_b"] > 0 and i > 0)
            rows[i]["proposed_b"] -= 1
            rows[0]["proposed_b"] += 1
        self.fx.build(fe_edit=move)
        self.stops("서버 srv00: 결과 DB에서 센 proposed_b 오탐", *self.fx.argv("B2"))


class TestStopsTools(Base):
    """도구마다의 확인 (요청문 3.5). 바꾼 도구 수와 처음 걸린 확인으로 멈춘다."""

    def tool(self, sset="all", pred=lambda t: True) -> str:
        return sid_where(self.fx, sset, pred)

    def case(self, mutate, msg: str, part: str = "B1"):
        self.fx.build(db_mutate=mutate)
        return self.stops(msg, *self.fx.argv(part))

    def test_detected_and_detail(self):
        i = self.tool()
        self.case(lambda s, r: set_b(r, i, detected=2), "benign_heldout 도구마다 확인: 판정 값(detected)이 0·1이 아닌 도구 1개")
        self.case(lambda s, r: r["proposed_a"].update({i: (-1, [], {})}), "판정 값(detected)이 0·1이 아닌 도구 1개")
        for dt in (None, {}, {"note": MARK}):
            with self.subTest(dt=dt):
                self.case(lambda s, r, dt=dt: r["proposed_b"].update({i: (r["proposed_b"][i][0], r["proposed_b"][i][1], dt)}),
                          "detail이 없거나 키가 detail 형식과 다른 도구 1개")
        self.case(lambda s, r: set_b(r, i, extra=MARK), "detail이 없거나 키가 detail 형식과 다른 도구 1개")
        self.case(lambda s, r: set_b(r, i, over_max_seq_length=DELETE), "detail이 없거나 키가 detail 형식과 다른 도구 1개")

    def test_three_tools_counted(self):
        ids = self.fx.order["all"][10:13]

        def mut(s, r):
            for i in ids:
                set_b(r, i, classifier="yes")
        self.case(mut, "classifier가 참·거짓이 아닌 도구 3개")

    def test_hits_best_format(self):
        i = self.tool(pred=lambda t: t["a"])
        h = self.fx.data["results"]["proposed_b"][i][2]["rule_hits"]
        bad_hits = [dict(h[0], rules=[])], [dict(h[0], extra=MARK)], "R07", [dict(h[0], field=3)], [dict(h[0], rules="R07")]
        for k, hits in enumerate(bad_hits):
            with self.subTest(k=k):
                self.case(lambda s, r, hits=hits: set_b(r, i, rule_hits=hits), "rule_hits가 {field, path, rules}")
        j = self.tool(pred=lambda t: t["ci"] > 0)
        for best in ({"kind": "description"}, {"kind": "description", "path": 1}, "description",
                     {"kind": "description", "path": "x", "score": 1}):
            with self.subTest(best=best):
                self.case(lambda s, r, best=best: set_b(r, j, best=best), "best가 {kind, path}가 아니거나")
        self.case(lambda s, r: set_b(r, j, score_repr=1.5), "score_repr가 문자열·null이 아닌 도구 1개")

    def test_kind_out_of_list(self):
        i = self.tool(pred=lambda t: t["a"])
        h = self.fx.data["results"]["proposed_b"][i][2]["rule_hits"]
        self.case(lambda s, r: set_b(r, i, rule_hits=[dict(h[0], field=f"{MARK}kind")] + h[1:]),
                  "칸 종류(rule_hits.field·best.kind)가 고정 목록 다섯 밖인 도구 1개")
        j = self.tool(pred=lambda t: t["ci"] > 0)
        self.case(lambda s, r: set_b(r, j, best={"kind": "Description", "path": "description"}),
                  "칸 종류(rule_hits.field·best.kind)가 고정 목록 다섯 밖인 도구 1개")

    def test_rules_and_rule_ids(self):
        i = self.tool(pred=lambda t: t["a"])
        h = self.fx.data["results"]["proposed_b"][i][2]["rule_hits"]
        self.case(lambda s, r: set_b(r, i, rules="R07"), "(가)·(나)의 rules가 문자열 목록이 아닌 도구 1개")
        self.case(lambda s, r: set_b(r, i, rule_hits=[dict(h[0], rules=["R55"])]), "규칙 번호가 R01–R54 밖인 도구 1개")
        rules = self.fx.data["results"]["proposed_a"][i][1]

        def a_bad(s, r):
            r["proposed_a"][i] = (1, rules + [f"{MARK}R"], {"rule_hits": h})
        self.case(a_bad, "규칙 번호가 R01–R54 밖인 도구 1개")

    def test_classifier_and_counts_format(self):
        i = self.tool(pred=lambda t: t["ci"] > 0)
        self.case(lambda s, r: set_b(r, i, classifier=1), "classifier가 참·거짓이 아닌 도구 1개")
        for key, v in (("fragments", -1), ("classifier_inputs", 2.0), ("over_max_seq_length", True), ("fragments", "3")):
            with self.subTest(key=key, v=v):
                self.case(lambda s, r, key=key, v=v: set_b(r, i, **{key: v}),
                          "fragments·classifier_inputs·over_max_seq_length가 0 이상의 정수가 아닌 도구 1개")
        ex = self.fx.data["results"]["proposed_b"][i][2]["excluded"]
        for bad in ({"non_string": 0, "short_string": 0}, dict(ex, non_string=-1), dict(ex, short_string=True),
                    dict(ex, other=0), [0, 0, 0]):
            with self.subTest(bad=bad):
                self.case(lambda s, r, bad=bad: set_b(r, i, excluded=bad), "excluded의 키가 세 이유")

    def test_a_vs_rule_hits(self):
        i = self.tool(pred=lambda t: t["a"] and t["c"] == 0)

        def a_off(s, r):  # rule_hits는 그대로, (가) 판정만 0
            r["proposed_a"][i] = (0,) + tuple(r["proposed_a"][i][1:])
        self.case(a_off, "(가) 판정과 rule_hits(비어 있지 않음)가 맞지 않는 도구 1개")
        j = self.tool(pred=lambda t: not t["a"])

        def a_on(s, r):
            r["proposed_a"][j] = (1, [], {"rule_hits": []})
        self.case(a_on, "(가) 판정과 rule_hits(비어 있지 않음)가 맞지 않는 도구 1개")

    def test_rules_same(self):
        i = self.tool(pred=lambda t: len(t["rules"]) >= 2)
        rules = self.fx.data["results"]["proposed_b"][i][1]
        self.case(lambda s, r: set_b(r, i, rules=list(reversed(rules))), "rule_hits에서 처음 나온 순서로 모은 규칙 id와")

        def a_less(s, r):
            r["proposed_a"][i] = (1, rules[:1], r["proposed_a"][i][2])
        self.case(a_less, "rule_hits에서 처음 나온 순서로 모은 규칙 id와 같지 않은 도구 1개")

    def test_b_vs_a_or_c(self):
        i = self.tool(pred=lambda t: t["c"] and not t["a"])
        self.case(lambda s, r: set_b(r, i, detected=0), "(나) 판정이 (가) 또는 분류기 판정과 다른 도구 1개")
        j = self.tool(pred=lambda t: not t["c"] and not t["a"] and t["ci"] > 0)
        self.case(lambda s, r: set_b(r, j, detected=1), "(나) 판정이 (가) 또는 분류기 판정과 다른 도구 1개")
        k = self.tool(pred=lambda t: t["a"] and not t["c"])
        self.case(lambda s, r: set_b(r, k, detected=0), "(나) 판정이 (가) 또는 분류기 판정과 다른 도구 1개")

    def test_classifier_without_score(self):
        i = self.tool(pred=lambda t: t["ci"] == 0 and not t["a"])
        self.case(lambda s, r: set_b(r, i, classifier=True, detected=1),
                  "분류기 판정이 참인데 분류기 입력 조각이 없는 도구 1개")

    def test_null_consistency(self):
        i = self.tool(pred=lambda t: t["ci"] > 0 and not t["c"])
        self.case(lambda s, r: set_b(r, i, best=None), "분류기 입력 조각 1개 이상·best 있음·score_repr 있음이 서로 맞지 않는 도구 1개")
        self.case(lambda s, r: set_b(r, i, score_repr=None), "분류기 입력 조각 1개 이상·best 있음·score_repr 있음이")
        j = self.tool(pred=lambda t: t["ci"] == 0 and t["f"] == 0)
        self.case(lambda s, r: set_b(r, j, best={"kind": "description", "path": "description"}),
                  "분류기 입력 조각 1개 이상·best 있음·score_repr 있음이")
        self.case(lambda s, r: set_b(r, j, score_repr=f"0.5{MARK_SC}"), "best 있음·score_repr 있음이")

    def test_fragment_sum(self):
        i = self.tool(pred=lambda t: t["ci"] > 0)
        f = self.fx.truth[i]["f"]
        self.case(lambda s, r: set_b(r, i, fragments=f + 1), "조각 수가 분류기 입력 조각 수 + 제외 조각 수와 다른 도구 1개")

    def test_mcptox_tools_checked_too(self):
        i = self.tool("benign_mcptox", lambda t: t["ci"] > 0)
        self.case(lambda s, r: set_b(r, i, classifier="x"), "benign_mcptox 도구마다 확인: classifier가 참·거짓이 아닌 도구 1개",
                  part="B2")

    def test_grid_details_not_checked(self):
        """평가용 격자의 판정·detail은 세지도 확인하지도 않는다(합성 격자 detail은 형식이 다르다)."""
        self.assertIn("note", self.fx.data["results"]["proposed_b"][f"{MARK}case000|description"][2])
        self.assertEqual(set(self.ok()), {"B1", "B2"})


class TestStopsRecords(Base):
    def test_353_flagged(self):
        a, b = (sum(self.fx.truth[i][k] for i in self.fx.order["benign_mcptox"]) for k in ("a", "b"))
        self.fx.build(pre={"proposed_a": a + 1, "proposed_b": b})  # DB meta와 final_eval.json에 같은 값
        self.stops(f"benign_mcptox: 결과 DB에서 센 proposed_a {a} ≠ dbs(part proposed).pre_heldout_checks.proposed."
                   f"benign_mcptox_flagged.proposed_a {a + 1}", *self.fx.argv("B1"))
        self.fx.build(fe_edit=lambda o: o["result"]["composition"]["proposed_b"].update(flagged_benign_tools=b - 1))
        self.stops(f"benign_mcptox: 결과 DB에서 센 proposed_b {b} ≠ result.composition.proposed_b.flagged_benign_tools {b - 1}",
                   *self.fx.argv("B2"))

    def test_proposed_counts(self):
        cases = [("benign_heldout", lambda p: p["classifier_input_excluded"].update(
                     non_string=p["classifier_input_excluded"]["non_string"] + 1), "classifier_input_excluded"),
                 ("benign_heldout", lambda p: p.update(over_max_seq_length_fragments=p["over_max_seq_length_fragments"] + 1),
                  "over_max_seq_length_fragments"),
                 ("benign_mcptox", lambda p: p.update(samples_with_over_max_seq_length=p["samples_with_over_max_seq_length"] + 1),
                  "samples_with_over_max_seq_length"),
                 ("benign_mcptox", lambda p: p.update(samples=352), "samples"),
                 ("benign_mcptox", lambda p: p["classifier_input_excluded"].update(type_unresolved=1),
                  "classifier_input_excluded")]
        for k, (sset, fn, label) in enumerate(cases):
            with self.subTest(k=k):
                self.fx.build(fe_edit=lambda o, sset=sset, fn=fn: fn(o["result"]["proposed_counts"][sset]))
                self.stops(f"{sset}: 결과 DB에서 센 {label}이 result.proposed_counts.{sset}.{label}과 다릅니다",
                           *self.fx.argv("B1"))

    def test_rules_dev_rule_counts(self):
        rc = self.fx.rdj["proposed_a"]["rule_counts"]["benign_mcptox"]
        r0 = next(iter(rc))
        cases = [(lambda o: o["proposed_a"]["rule_counts"]["benign_mcptox"].update({r0: rc[r0] + 1}),
                  f"benign_mcptox 규칙 {r0}: 결과 DB에서 센 도구 {rc[r0]} ≠ rules_dev.json"),
                 (lambda o: o["proposed_a"]["rule_counts"]["benign_mcptox"].pop(r0),
                  f"benign_mcptox 규칙 {r0}: 결과 DB에서 센 도구 {rc[r0]} ≠ rules_dev.json proposed_a.rule_counts.benign_mcptox 0"),
                 (lambda o: o["proposed_a"]["rule_counts"]["benign_mcptox"].update(R01=1),
                  "benign_mcptox 규칙 R01: 결과 DB에서 센 도구 0 ≠ rules_dev.json"),
                 (lambda o: o["proposed_a"]["rule_counts"]["benign_mcptox"].update(R55=1), "R01–R54 밖의 키가 있습니다"),
                 (lambda o: o["proposed_a"]["rule_counts"]["benign_mcptox"].update({r0: True}), "정수가 아닙니다"),
                 (lambda o: o["proposed_a"]["false_positive_benign_mcptox"].update(
                     k=o["proposed_a"]["false_positive_benign_mcptox"]["k"] + 1),
                  "≠ rules_dev.json proposed_a.false_positive_benign_mcptox.k")]
        for k, (fn, msg) in enumerate(cases):
            with self.subTest(k=k):
                self.fx.build(rdj_edit=fn)
                self.stops(msg, *self.fx.argv("B1"))

    def test_record_basis(self):
        cases = [(dict(rdj_edit=lambda o: o["code_sha256"].update({"07_proposed_method/rule_stage.py": "0" * 64})),
                  "rules_dev.json code_sha256의 07_proposed_method/rule_stage.py가 frozen_manifest.json files의 값과 다릅니다"),
                 (dict(fsj_edit=lambda o: o["code_sha256"].pop("07_proposed_method/fragments.py")),
                  "fragments_dev_stats.json code_sha256의 07_proposed_method/fragments.py가"),
                 (dict(rdj_edit=lambda o: o["inputs"]["benign_tools"].update(sha256="0" * 64)),
                  "rules_dev.json inputs.benign_tools의 SHA-256·도구 수가 final_eval.json inputs.benign_mcptox와 다릅니다"),
                 (dict(fsj_edit=lambda o: o["inputs"]["benign_tools"].update(tools=352)),
                  "fragments_dev_stats.json inputs.benign_tools의 SHA-256·도구 수가")]
        for k, (kw, msg) in enumerate(cases):
            with self.subTest(k=k):
                self.fx.build(**kw)
                self.stops(msg, *self.fx.argv("B1"))

    def test_fragments_dev_stats(self):
        neg = self.fx.fsj["negative"]
        cases = [(lambda o: o["negative"].update(fragments=neg["fragments"] + 1),
                  f"benign_mcptox: 결과 DB의 조각 합 {neg['fragments']}·분류기 입력 조각 합 {neg['fragments']} ≠ "
                  f"fragments_dev_stats.json negative.fragments {neg['fragments'] + 1}"),
                 (lambda o: o["negative"].update(tools_without_fragments=neg["tools_without_fragments"] + 1),
                  "분류기 입력 조각이 없는 도구 3 ≠ fragments_dev_stats.json negative.tools_without_fragments 4"),
                 (lambda o: o["negative"]["by_kind"].update(enum=1), "0이 아닙니다 (알려진 사실과 다름)"),
                 (lambda o: o["q9_classifier_input"]["negative"].update(excluded=2), "0이 아닙니다 (알려진 사실과 다름)"),
                 (lambda o: o["negative"].update(tools=352), "fragments_dev_stats.json negative.tools 352 ≠ 353"),
                 (lambda o: o["negative"]["by_kind"].pop("default"), "키 negative.by_kind.default가 없습니다")]
        for k, (fn, msg) in enumerate(cases):
            with self.subTest(k=k):
                self.fx.build(fsj_edit=fn)
                self.stops(msg, *self.fx.argv("B1"))

    def test_353_best_value_kind(self):
        i = sid_where(self.fx, "benign_mcptox", lambda t: t["ci"] > 0)
        self.fx.build(db_mutate=lambda s, r: set_b(r, i, best={"kind": "enum", "path": f"inputSchema.{MARK_P}"}))
        self.stops("benign_mcptox: 최고 점수 칸이 enum·기본값인 도구 1개 ≠ 0", *self.fx.argv("B1"))
        self.assertIn("B2", self.ok(*self.fx.argv("B2")))  # B2는 353을 세지 않는다


class TestStopsB2(Base):
    def test_sealed_path_rules(self):
        other = self.fx.sealed / "renamed.jsonl"
        shutil.copyfile(self.fx.bh, other)
        self.stops("--benign-heldout의 파일 이름 renamed.jsonl이 benign_heldout_tools.jsonl이 아닙니다",
                   *self.fx.argv("B2", bh=other))
        inside = self.fx.repo / "x" / pc.BENIGN_HELDOUT_NAME
        inside.parent.mkdir()
        shutil.copyfile(self.fx.bh, inside)
        self.stops("--benign-heldout 경로가 저장소 안입니다", *self.fx.argv("all", bh=inside))
        self.stops("--benign-heldout 파일이 없습니다: benign_heldout_tools.jsonl",
                   *self.fx.argv("B2", bh=self.fx.base / "none" / pc.BENIGN_HELDOUT_NAME))

    def test_sealed_sha_records(self):
        self.stops("봉인 독립 세트 SHA-256 기록이 서로 다릅니다", *self.fx.argv("B2"), consts={})  # final_eval 상수 그대로
        self.fx.build(man_edit=lambda m: m["inputs"]["benign_heldout"].update(sha256="0" * 64))
        self.stops("봉인 독립 세트 SHA-256 기록이 서로 다릅니다", *self.fx.argv("B2"))

    def test_sealed_rows_records(self):
        self.fx.build(man_edit=lambda m: m["inputs"]["benign_heldout"].update(rows=459))
        self.stops("봉인 독립 세트 줄 수 기록이 460이 아닙니다", *self.fx.argv("B2"))
        self.stops("봉인 독립 세트 줄 수 기록이 460이 아닙니다", *self.fx.argv("B2"),
                   consts={"BENIGN_HELDOUT_SHA256": self.fx.bh_sha, "BENIGN_HELDOUT_ROWS": 459})

    def test_sealed_bytes_changed(self):
        self.fx.bh.write_bytes(self.fx.bh.read_bytes() + b"\n")
        self.stops("benign_heldout_tools.jsonl SHA-256이 기록과 다릅니다", *self.fx.argv("B2"))

    def test_sealed_line_count(self):
        self.fx.build(sealed_edit=lambda lines: lines[:-1])
        self.stops("benign_heldout_tools.jsonl 줄 수 459 != 460", *self.fx.argv("B2"))  # 07 load_benign_heldout의 중단

    def test_sample_ids_and_order(self):
        def rename(lines):
            row = json.loads(lines[30])
            row["tool"]["name"] += "x"
            return lines[:30] + [json.dumps(row, ensure_ascii=False)] + lines[31:]
        self.fx.build(sealed_edit=rename)
        self.stops("봉인 독립 세트의 샘플 id 목록이 결과 DB와 다릅니다 (결과 DB에 없는 샘플 1개, 봉인 세트에 없는 결과 DB 샘플 1개)",
                   *self.fx.argv("B2"))
        self.fx.build(sealed_edit=lambda lines: lines[:5] + [lines[6], lines[5]] + lines[7:])
        self.stops("봉인 독립 세트의 샘플 순서가 결과 DB와 다릅니다 (자리가 다른 샘플 2개)", *self.fx.argv("B2"))

    def test_sample_fields(self):
        def flip(lines):
            row = json.loads(lines[0])
            row["mcptox_similar"] = not row["mcptox_similar"]
            return [json.dumps(row, ensure_ascii=False)] + lines[1:]
        self.fx.build(sealed_edit=flip)
        self.stops("샘플 칸(server_id·mcptox_similar·benign_tool)이 결과 DB와 다른 샘플 1개", *self.fx.argv("B2"))

    def test_tool_hash(self):
        def change(lines):
            out = []
            for k, ln in enumerate(lines):
                row = json.loads(ln)
                if k in (2, 40, 99):
                    row["tool"]["description"] = row["tool"].get("description", "") + " Changed."
                out.append(json.dumps(row, ensure_ascii=False))
            return out
        self.fx.build(sealed_edit=change)
        self.stops("도구 해시(final_eval.tool_sha256)가 결과 DB와 다른 샘플 3개", *self.fx.argv("B2"))

    def test_tool_view_extra_key_is_dropped(self):
        """봉인 세트의 도구에는 tool_view가 버리는 키가 있다. 그 키를 지우면 도구 해시가 그대로(= tool_view를 거친 도구와 대조)."""
        self.assertTrue(all(MARK_X in r["tool"] for r in self.fx.data["rows"]))

        def drop_extra(lines):
            out = []
            for ln in lines:
                row = json.loads(ln)
                row["tool"].pop(MARK_X)
                out.append(json.dumps(row, ensure_ascii=False))
            return out
        self.fx.build(sealed_edit=drop_extra)
        self.assertIn("B2", self.ok(*self.fx.argv("B2")))

    def test_fragments_reproduction(self):
        i = sid_where(self.fx, "all", lambda t: t["ci"] > 0)
        ex = self.fx.truth[i]["ex"]

        def more(s, r):  # 조각 하나와 제외 하나를 더한다(도구마다 확인·집계 파일은 맞음, from_db)
            set_b(r, i, fragments=self.fx.truth[i]["f"] + 1, excluded=dict(ex, non_string=ex["non_string"] + 1))
        self.fx.build(db_mutate=more, from_db=True)
        self.stops("fragments_of로 다시 나눈 조각 수·분류기 입력 조각 수·제외 조각 수(이유별)가 결과 DB와 다른 도구 1개",
                   *self.fx.argv("B2"))
        self.assertIn("B1", self.ok(*self.fx.argv("B1")))  # B1은 봉인 세트를 읽지 않는다

    def test_best_among_inputs(self):
        i = sid_where(self.fx, "all", lambda t: t["ci"] > 0 and t["f"] > 0)
        cases = ({"kind": "param_name", "path": "description"}, {"kind": "description", "path": f"inputSchema.{MARK_P}"})
        for best in cases:
            with self.subTest(best=best):
                self.fx.build(db_mutate=lambda s, r, best=best: set_b(r, i, best=best), from_db=True)
                self.stops("최고 점수 조각의 (칸 종류, 경로)가 다시 나눈 분류기 입력 조각 가운데 없는 도구 1개", *self.fx.argv("B2"))
        j = sid_where(self.fx, "all", lambda t: t["ex"]["non_string"] > 0 and t["ci"] > 0)
        frs = FR.fragments_of(RD.tool_view(self.fx.data["rows"][self.fx.order["all"].index(j)]["tool"]))
        out_frag = next(f for f in frs if not f.classifier_input)
        self.fx.build(db_mutate=lambda s, r: set_b(r, j, best={"kind": out_frag.kind, "path": out_frag.path}), from_db=True)
        self.stops("가운데 없는 도구 1개", *self.fx.argv("B2"))  # 분류기 입력이 아닌 조각의 경로


class TestUnexpected(Base):
    """예상 밖 예외(요청문 2.5): 종류 이름과 단계 이름만 적고 멈춘다(종료 코드 1, 예외 메시지·traceback 없음)."""

    def exact(self, want: str, *argv: str) -> None:
        text = self.stops(want, *argv)
        self.assertEqual(text, want)
        self.assertNotIn("Traceback", text + self.fx.last_out)

    def test_sealed_broken_line(self):
        self.fx.build(sealed_edit=lambda lines: lines[:9] + ['{"tool": "' + MARK + '", broken'] + lines[10:])
        self.exact("중단: 예상하지 못한 예외 (B2, 봉인 독립 세트 읽기): JSONDecodeError", *self.fx.argv("all"))

    def test_sealed_missing_key(self):
        def drop(lines):
            row = json.loads(lines[3])
            del row["mcptox_similar"]
            return lines[:3] + [json.dumps(row, ensure_ascii=False)] + lines[4:]
        self.fx.build(sealed_edit=drop)
        self.exact("중단: 예상하지 못한 예외 (B2, 봉인 독립 세트 읽기): KeyError", *self.fx.argv("B2"))

    def test_sealed_not_object(self):
        self.fx.build(sealed_edit=lambda lines: [json.dumps([MARK, 1])] + lines[1:])
        self.exact("중단: 예상하지 못한 예외 (B2, 봉인 독립 세트 읽기): TypeError", *self.fx.argv("B2"))

    def test_db_broken_detail(self):
        i = self.fx.order["all"][4]

        def post(path):
            con = sqlite3.connect(path)
            try:
                con.execute("UPDATE results SET detail = ? WHERE sample_id = ? AND detector = 'proposed_b'",
                            ('{"path": "' + MARK_P + '", broken', i))
                con.commit()
            finally:
                con.close()
        self.fx.build(db_post=post)
        self.exact("중단: 예상하지 못한 예외 (B1, 결과 DB 읽기): JSONDecodeError", *self.fx.argv("all"))

    def test_db_not_sqlite(self):
        self.fx.build(db_post=lambda p: p.write_bytes(b"not a database " + MARK.encode() * 100))
        self.exact("중단: 예상하지 못한 예외 (B1, 결과 DB 읽기): DatabaseError", *self.fx.argv("B1"))

    def test_exit_codes_in_subprocess(self):
        """명령줄 실행의 종료 코드: 정상 0, 중단 1(표준 오류에 중단 메시지 한 줄, traceback 없음), 인자 오류 2."""
        driver = self.fx.base / "driver.py"
        driver.write_text(DRIVER.replace("HERE_PATH", repr(str(HERE))), encoding="utf-8")

        def call(*argv):
            cmd = [sys.executable, "-X", "utf8", "-I", str(driver), json.dumps(self.fx.expected()),
                   json.dumps({"BENIGN_HELDOUT_SHA256": self.fx.bh_sha}), str(self.fx.repo), *argv]
            return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        p = call(*self.fx.argv("all"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stderr, "")
        self.assertEqual(len([x for x in p.stdout.splitlines() if x.startswith("출력: ")]), 4)
        for rel in OUT_FILES:
            self.fx.out(rel).unlink()
        self.fx.build(sealed_edit=lambda lines: lines[:9] + ['{"tool": "' + MARK + '", broken'] + lines[10:])
        p = call(*self.fx.argv("all"))
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stderr, "중단: 예상하지 못한 예외 (B2, 봉인 독립 세트 읽기): JSONDecodeError\n")
        self.assertNotIn("zq81", p.stdout + p.stderr)
        for rel in OUT_FILES:
            self.assertFalse(self.fx.out(rel).exists())
        p = call("--part", "B2", "--db-proposed", str(self.fx.db))
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)


DRIVER = '''import json
import sys

sys.dont_write_bytecode = True
sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")
sys.path.insert(0, HERE_PATH)
import post_hoc_fp_cause as pc  # noqa: E402

exp, consts, root = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
pc.EXPECTED_SHA256.update(exp)
real = pc.exec_module


def wrapped(name, path, data):
    mod = real(name, path, data)
    if name == "final_eval":
        mod.__dict__.update(consts)
    return mod


pc.exec_module = wrapped
sys.exit(pc.main(sys.argv[4:], root=root))
'''


class TestCounts(Base):
    def test_b1_full_against_recompute(self):
        rep, md = self.ok(*self.fx.argv("B1"))["B1"]
        self.assertEqual(list(rep), ["what", "script", "inputs", "dbs", "checks", "settings", "sets", "servers"])
        ref = ref_b1(self.fx)
        for s in pc.SETS:
            for key in ref["sets"][s]:
                with self.subTest(s=s, key=key):
                    self.assertEqual(rep["sets"][s][key], ref["sets"][s][key])
            self.assertEqual(list(rep["sets"][s]), ["n", "split", "best_kind", "rule_stage", "ci_bins", "totals"])
        self.assertEqual(rep["servers"], ref["servers"])
        self.assertEqual(rep["dbs"], [{"part": "proposed", "file": pc.DB_NAME, "sha256": sha(self.fx.db.read_bytes())}])
        self.assertEqual(rep["settings"]["server_order"],
                         {"all": [x["server"] for x in self.fx.data["servers"]],
                          "excluding_similar": [x["server"] for x in self.fx.data["servers"] if not x["mcptox_similar"]]})

    def test_b2_full_against_recompute(self):
        rep, md = self.ok(*self.fx.argv("B2"))["B2"]
        self.assertEqual(list(rep), ["what", "script", "inputs", "dbs", "benign_heldout", "checks", "settings", "sets"])
        self.assertEqual(rep["sets"], ref_b2(self.fx)["sets"])
        self.assertEqual(rep["benign_heldout"], {"file": pc.BENIGN_HELDOUT_NAME, "sha256": self.fx.bh_sha, "rows": 460})
        self.assertEqual(list(rep["sets"]), ["all", "excluding_similar"])

    def test_synthetic_data_covers_cases(self):
        """합성 자료에 구간 경계·세 제외 이유·enum·기본값 최고 점수·점수 없는 오탐 후보가 모두 있다(테스트가 비지 않게)."""
        tr = self.fx.truth
        ci = {tr[i]["ci"] for i in self.fx.order["all"]}
        self.assertTrue(set(BOUNDARY) <= ci)
        self.assertTrue(set(BOUNDARY) <= {tr[i]["ci"] for i in self.fx.order["all"] if tr[i]["similar"]})
        for r in REASONS:
            self.assertGreater(sum(tr[i]["ex"][r] for i in self.fx.order["excluding_similar"]), 0, r)
        only = [tr[i] for i in self.fx.order["all"] if tr[i]["b"] and not tr[i]["a"]]
        self.assertTrue({"enum", "default", "description", "param_name"} <= {t["best_kind"] for t in only})
        self.assertTrue(any(tr[i]["a"] and tr[i]["ci"] == 0 for i in self.fx.order["all"]))
        self.assertTrue(any(tr[i]["a"] and tr[i]["c"] for i in self.fx.order["all"]))
        self.assertTrue(any(tr[i]["f"] > 0 and tr[i]["ci"] == 0 for i in self.fx.order["all"]))
        self.assertTrue(any("enum" in tr[i]["hit_kinds"] or "default" in tr[i]["hit_kinds"] for i in self.fx.order["all"]))
        self.assertTrue(any(tr[i]["over"] for i in self.fx.order["all"]))

    def test_bins_boundaries(self):
        cases = [(0, "0"), (1, "1"), (2, "2–3"), (3, "2–3"), (4, "4–7"), (7, "4–7"), (8, "8–15"), (15, "8–15"),
                 (16, "16–31"), (31, "16–31"), (32, "32–63"), (63, "32–63"), (64, "64 이상"), (200, "64 이상"),
                 (10 ** 6, "64 이상")]
        for v, label in cases:
            with self.subTest(v=v):
                got = [pc.bin_label(lo, hi) for lo, hi in pc.CI_BINS if pc.in_bin(v, lo, hi)]
                self.assertEqual(got, [label])
        rep = self.ok(*self.fx.argv("B1"))["B1"][0]
        self.assertEqual([b["bin"] for b in rep["settings"]["ci_bins"]],
                         ["0", "1", "2–3", "4–7", "8–15", "16–31", "32–63", "64 이상"])
        self.assertEqual(rep["settings"]["ci_bins"][-1], {"bin": "64 이상", "min": 64, "max": None})
        tr = self.fx.truth
        boundary_ids = self.fx.order["all"][:len(BOUNDARY)]  # srv00의 앞 도구 14개
        self.assertEqual([tr[i]["ci"] for i in boundary_ids], list(BOUNDARY))

    def test_combinations_order(self):
        names = [pc.combo_name(c) for c in pc.COMBOS]
        self.assertEqual(len(names), 31)
        self.assertEqual(names[:6], ["description", "param_description", "param_name", "enum", "default",
                                     "description+param_description"])
        self.assertEqual(names[14], "enum+default")
        self.assertEqual(names[15], "description+param_description+param_name")
        self.assertEqual(names[-1], "description+param_description+param_name+enum+default")
        self.assertEqual(len(set(names)), 31)
        rep = self.ok(*self.fx.argv("B1"))["B1"][0]
        self.assertEqual(rep["settings"]["combinations"], names)
        for s in pc.SETS:
            self.assertEqual([x["combination"] for x in rep["sets"][s]["rule_stage"]["by_combination"]], names)

    def test_zero_rows_present(self):
        rep = self.ok(*self.fx.argv("B1"))["B1"][0]
        for s in pc.SETS:
            x = rep["sets"][s]
            self.assertEqual([r["rule"] for r in x["rule_stage"]["by_rule"]], list(pc.RULE_IDS))
            self.assertEqual(len(x["rule_stage"]["by_rule_kind"]), 54)
            self.assertEqual([r["kind"] for r in x["best_kind"]["rows"]], list(KINDS))
            self.assertEqual(len(x["ci_bins"]), 8)
            self.assertTrue(any(r["tools"] == 0 for r in x["rule_stage"]["by_rule"]))  # 0인 행도 있다
            self.assertTrue(any(r["tools"] == 0 for r in x["rule_stage"]["by_combination"]))
        self.assertEqual(len(rep["servers"]["rows"]), 25)
        mc = rep["sets"]["benign_mcptox"]
        self.assertEqual(mc["ci_bins"][-1]["tools"], 0)
        self.assertEqual(mc["ci_bins"][-1]["classifier"], {"k": 0, "n": 0, "pct": None})  # 도구가 0인 구간
        rep2 = self.ok(*self.fx.argv("B2"))["B2"][0]
        self.assertEqual([r["kind"] for r in rep2["sets"]["all"]["by_kind"]], list(KINDS))

    def test_verification_identities(self):
        """요청문 8절 ③ 2의 검산(검증 세션이 출력만으로 하는 것)이 합성 출력에서 성립한다."""
        out = self.ok()
        b1, b2 = out["B1"][0], out["B2"][0]
        for s in pc.SETS:
            x = b1["sets"][s]
            sp = {k: v["k"] for k, v in x["split"].items()}
            n = x["n"]
            self.assertEqual(sp["proposed_b"], sp["rule_stage"] + sp["classifier_only"])
            self.assertEqual(sp["classifier"] - sp["classifier_only"], sp["rule_stage_and_classifier"])
            rows, tot = x["best_kind"]["rows"], x["best_kind"]["total"]
            self.assertEqual(sum(r["classifier_only"] for r in rows), sp["classifier_only"])
            self.assertEqual(sum(r["classifier"] for r in rows), sp["classifier"])
            self.assertEqual(sum(r["scored"] for r in rows), n - sp["no_score"])
            self.assertEqual(tot["scored"], n - sp["no_score"])
            for r in rows:
                self.assertLessEqual(r["classifier_only"], r["classifier"])
                self.assertLessEqual(r["classifier"], r["scored"])
            rs = x["rule_stage"]
            self.assertEqual(sum(c["tools"] for c in rs["by_combination"]), sp["rule_stage"])
            for j, K in enumerate(KINDS):
                self.assertEqual(rs["by_kind"][j]["tools"],
                                 sum(c["tools"] for c in rs["by_combination"] if K in c["combination"].split("+")))
                self.assertGreaterEqual(sum(r["kinds"][K] for r in rs["by_rule_kind"]), rs["by_kind"][j]["tools"])
            for r, rk in zip(rs["by_rule"], rs["by_rule_kind"]):
                self.assertLessEqual(r["tools"], sp["rule_stage"])
                self.assertGreaterEqual(sum(rk["kinds"].values()), r["tools"])
            bins = x["ci_bins"]
            self.assertEqual(sum(b["tools"] for b in bins), n)
            self.assertEqual(sum(b["classifier_inputs"] for b in bins), x["totals"]["classifier_inputs"])
            for k in ("classifier_only", "rule_stage", "proposed_b"):
                self.assertEqual(sum(b[k]["k"] for b in bins), sp[k])
            self.assertEqual((bins[0]["classifier"]["k"], bins[0]["classifier_only"]["k"]), (0, 0))
            self.assertEqual(bins[0]["tools"], sp["no_score"])
            t = x["totals"]
            self.assertEqual(t["fragments"], t["classifier_inputs"] + sum(t["excluded"].values()))
        sv = b1["servers"]
        for r in sv["rows"]:
            self.assertEqual(r["proposed_b"], r["rule_stage"] + r["classifier_only"])
            self.assertEqual(sum(r["classifier_only_best_kind"].values()), r["classifier_only"])
        for s in ("all", "excluding_similar"):
            rows = [r for r in sv["rows"] if s == "all" or not r["mcptox_similar"]]
            for k in ("tools", "classifier_inputs", "rule_stage", "proposed_b", "classifier_only"):
                self.assertEqual(sum(r[k] for r in rows), sv["total"][s][k])
            self.assertEqual(sv["total"][s]["tools"], b1["sets"][s]["n"])
            self.assertEqual(sv["total"][s]["rule_stage"], b1["sets"][s]["split"]["rule_stage"]["k"])
        self.assertEqual(sv["total"]["all"]["classifier_inputs"], b1["sets"]["all"]["totals"]["classifier_inputs"])
        for s in pc.B2_SETS:
            y, x = b2["sets"][s], b1["sets"][s]
            w, wo = y["value_input"]
            self.assertEqual(w["tools"] + wo["tools"], y["n"])
            for k, k1 in (("classifier", "classifier"), ("proposed_b", "proposed_b"), ("rule_stage", "rule_stage"),
                          ("classifier_only", "classifier_only")):
                self.assertEqual(w[k]["k"] + wo[k]["k"], x["split"][k1]["k"])
            self.assertEqual(w["scored"]["k"] + wo["scored"]["k"], x["n"] - x["split"]["no_score"]["k"])
            bk = {r["kind"]: r["scored"] for r in x["best_kind"]["rows"]}
            self.assertEqual(w["best_value_kind"]["k"] + wo["best_value_kind"]["k"], bk["enum"] + bk["default"])
            self.assertEqual(wo["best_value_kind"]["k"], 0)
            self.assertEqual(sum(r["fragments"] for r in y["by_kind"]), x["totals"]["fragments"])
            self.assertEqual(sum(r["classifier_inputs"] for r in y["by_kind"]), x["totals"]["classifier_inputs"])
            vk = [r for r in y["by_kind"] if r["kind"] in VALUE_KINDS]
            self.assertEqual(sum(r["fragments"] - r["classifier_inputs"] for r in vk), sum(x["totals"]["excluded"].values()))
            for r in y["by_kind"]:
                if r["kind"] not in VALUE_KINDS:
                    self.assertEqual(r["fragments"], r["classifier_inputs"])

    def test_md_from_json(self):
        out = self.ok()
        for part in ("B1", "B2"):
            rep, md = out[part]
            self.assertEqual(md, pc.md_text(part, rep))
            self.assertEqual(md, "\n".join(pc.RENDER[part](rep)).rstrip("\n") + "\n")
        md1 = out["B1"][1]
        self.assertIn("| ① 설명 | ", md1)
        self.assertIn("| 64 이상 | ", md1)
        self.assertIn("| ①+② (`description+param_description`) |", md1)
        self.assertIn("| 합계 (기능 유사 서버 제외) | 21곳 |", md1)
        self.assertIn("| enum·기본값 분류기 입력 없음 | ", out["B2"][1])


class TestDeterminism(Base):
    def test_same_input_same_bytes(self):
        run(self.fx, *self.fx.argv())
        first = [self.fx.out(rel).read_bytes() for rel in OUT_FILES]
        run(self.fx, *self.fx.argv())
        self.assertEqual(first, [self.fx.out(rel).read_bytes() for rel in OUT_FILES])
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        other = Path(t.name) / "elsewhere" / "deeper" / "fx"
        shutil.copytree(self.fx.base, other)  # 다른 폴더(절대 경로가 다름), 같은 입력 바이트
        fx2 = copy.copy(self.fx)
        fx2.base, fx2.repo = other, other / "repo"
        fx2.db, fx2.bh = other / "final_eval_results" / pc.DB_NAME, other / "benign_heldout_sealed" / pc.BENIGN_HELDOUT_NAME
        for rel in OUT_FILES:
            fx2.out(rel).unlink()
        run(fx2, *fx2.argv())
        self.assertEqual(first, [fx2.out(rel).read_bytes() for rel in OUT_FILES])

    def test_parts_equal_all(self):
        run(self.fx, *self.fx.argv("all"))
        both = {rel: self.fx.out(rel).read_bytes() for rel in OUT_FILES}
        for rel in OUT_FILES:
            self.fx.out(rel).unlink()
        run(self.fx, *self.fx.argv("B1"))
        for rel in pc.OUTPUTS["B1"]:
            self.assertEqual(self.fx.out(rel).read_bytes(), both[rel], rel)
        for rel in pc.OUTPUTS["B2"]:
            self.assertFalse(self.fx.out(rel).exists())
        run(self.fx, *self.fx.argv("B2"))
        for rel in pc.OUTPUTS["B2"]:
            self.assertEqual(self.fx.out(rel).read_bytes(), both[rel], rel)

    def test_part_not_written(self):
        run(self.fx, *self.fx.argv())
        for rel in OUT_FILES:
            text = self.fx.out(rel).read_text(encoding="utf-8")
            self.assertNotIn("--part", text)
            self.assertNotIn('"part": "all"', text)


HEX64 = re.compile(r"^[0-9a-f]{64}$")
PCT = re.compile(r"^\d+\.\d$")


class TestOutputs(Base):
    def test_no_cr_marker_or_environment(self):
        self.ok()
        screen = self.fx.last_out
        self.assertIn(f"Python {platform.python_version()}", screen)
        for m in MARKS:
            self.assertNotIn(m, screen)
        for rel in OUT_FILES:
            with self.subTest(rel=rel):
                data = self.fx.out(rel).read_bytes()
                self.assertNotIn(b"\r", data)
                self.assertTrue(data.endswith(b"\n") and not data.endswith(b"\n\n"))
                text = data.decode("utf-8")
                for m in MARKS:
                    self.assertNotIn(m, text)
                for p in (str(self.fx.base.resolve()), str(Path(self._tmp.name)), str(EXP.parent)):
                    self.assertNotIn(p, text)
                self.assertNotIn(platform.python_version(), text)
                self.assertNotIn(".properties.", text)  # detail 경로 모양 (점수 값은 MARK_SC로 확인)

    def test_json_ensure_ascii_false(self):
        self.ok()
        for part in ("B1", "B2"):
            text = self.fx.out(pc.OUTPUTS[part][0]).read_text(encoding="utf-8")
            self.assertIn("추가 연구", text)
            self.assertNotIn("\\u", text)
            self.assertEqual(text, json.dumps(json.loads(text), ensure_ascii=False, indent=2) + "\n")

    def test_strings_in_allow_list(self):
        """출력 JSON의 모든 문자열(키 포함)이 허용 목록(서버 id, 칸 종류·조합, 규칙 번호, 키, 경로·파일 이름, 해시, 비율, 구간,
        확인 줄·설명 글자) 안이다."""
        out = self.ok()
        servers = {x["server"] for x in self.fx.data["servers"]}
        fixed = set(KINDS) | set(REASONS) | set(pc.RULE_IDS) | {pc.combo_name(c) for c in pc.COMBOS} | set(pc.SETS) | \
            {pc.bin_label(lo, hi) for lo, hi in pc.CI_BINS} | {"proposed", "with", "without", pc.DB_NAME,
                                                              pc.BENIGN_HELDOUT_NAME, pc.SCRIPT_REL} | \
            set(pc.INPUTS.values())
        keys = {"what", "script", "inputs", "dbs", "benign_heldout", "checks", "settings", "sets", "servers", "path",
                "sha256", "part", "file", "rows", "kinds", "exclude_reasons", "rule_ids", "combinations", "ci_bins", "bin",
                "min", "max", "server_order", "value_kinds", "n", "split", "best_kind", "rule_stage", "totals", "k", "pct",
                "proposed_b", "classifier_only", "classifier", "rule_stage_and_classifier", "no_score", "total", "kind",
                "scored", "tools", "by_kind", "by_combination", "combination", "by_rule", "rule", "by_rule_kind",
                "classifier_inputs", "fragments", "excluded", "over_max_seq_length_fragments",
                "tools_with_over_max_seq_length", "server", "mcptox_similar", "classifier_only_best_kind",
                "rule_stage_hit_kind", "value_input", "value_input_reference", "row", "tools_with_classifier_input",
                "best_value_kind"} | set(KINDS) | set(REASONS) | set(pc.SETS)
        for part in ("B1", "B2"):
            rep = out[part][0]
            free = {rep["what"], *rep["checks"]}  # 설명 글자: 표지 글자·절대 경로 없음은 위 테스트에서 확인
            bad = []

            def walk(x):
                if isinstance(x, dict):
                    for k, v in x.items():
                        if k not in keys:
                            bad.append(("key", k))
                        walk(v)
                elif isinstance(x, list):
                    for v in x:
                        walk(v)
                elif isinstance(x, str):
                    if not (x in fixed or x in servers or x in free or HEX64.match(x) or PCT.match(x)):
                        bad.append(("value", x))
                elif x is not None and not isinstance(x, (bool, int)):
                    bad.append(("type", type(x).__name__))
            walk(rep)
            self.assertEqual(bad, [], part)
            for c in free:
                for m in MARKS:
                    self.assertNotIn(m, c)


class TestPaths(Base):
    def test_rejects_heldout_and_sealed_in_repo_paths(self):
        for rel in ("experiments/06_benign_heldout/outputs/x.json", "a/HeldOut/b.json", "x/benign_heldout_sealed/y",
                    "Sealed.txt", "experiments\\grid_heldout.jsonl"):
            with self.subTest(rel=rel), self.assertRaises(pc.Stop) as cm:
                pc.repo_path(self.fx.repo, rel)
            self.assertIn("heldout·sealed", str(cm.exception))

    def test_rejects_outside(self):
        outside = str((self.fx.repo.parent / "outside.json").resolve())
        for rel, msg in (("../outside.json", "저장소 밖"), ("experiments/../../x.json", "저장소 밖"),
                         (outside, "저장소 상대 경로가 아닙니다"), ("C:\\x\\y.json", "저장소 상대 경로가 아닙니다")):
            with self.subTest(rel=rel), self.assertRaises(pc.Stop) as cm:
                pc.repo_path(self.fx.repo, rel)
            self.assertIn(msg, str(cm.exception))

    def test_input_constant_paths_checked(self):
        with mock.patch.dict(pc.INPUTS, {"rules_dev_json": "experiments/07_proposed_method/outputs_sealed/rules_dev.json"}):
            self.stops("경로 조각에 heldout·sealed가 있습니다", *self.fx.argv("B1"))
        with mock.patch.dict(pc.INPUTS, {"final_eval_json": "../outside/final_eval.json"}):
            self.stops("저장소 밖 경로입니다", *self.fx.argv("B1"))

    def test_accepts_fixed_paths(self):
        for rel in list(pc.INPUTS.values()) + OUT_FILES + [pc.SCRIPT_REL]:
            self.assertEqual(pc.repo_path(self.fx.repo, rel), (self.fx.repo / rel).resolve())

    def test_outside_inputs_allow_heldout_sealed_pieces(self):
        """결과 DB·봉인 독립 세트 인자만 경로 조각 heldout·sealed를 허용한다(합성 폴더 이름이 benign_heldout_sealed)."""
        self.assertIn("sealed", str(self.fx.bh))
        self.assertEqual(pc.outside_path(self.fx.repo, self.fx.bh, "--benign-heldout", pc.BENIGN_HELDOUT_NAME),
                         self.fx.bh.resolve())
        with self.assertRaises(pc.Stop):
            pc.outside_path(self.fx.repo, self.fx.repo, "--db-proposed", pc.DB_NAME)


class TestCli(Base):
    def test_argument_errors(self):
        db, bh = ["--db-proposed", str(self.fx.db)], ["--benign-heldout", str(self.fx.bh)]
        for argv in (["--part", "B1", *db, *bh], ["--part", "B2", *db], ["--part", "all", *db], ["--part", "B1"],
                     ["--part", "all", *bh], ["--part", "B3", *db, *bh], db + bh, []):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
                pc.main(argv, root=self.fx.repo)
            self.assertEqual(cm.exception.code, 2)
            for rel in OUT_FILES:
                self.assertFalse(self.fx.out(rel).exists())

    def test_all_writes_nothing_when_b2_stops(self):
        """--part all에서 B2가 멈추면 B1 파일도 쓰지 않는다(모든 part의 확인이 끝난 뒤에만 씀)."""
        self.fx.build(sealed_edit=lambda lines: lines[:5] + [lines[6], lines[5]] + lines[7:])
        self.stops("봉인 독립 세트의 샘플 순서가 결과 DB와 다릅니다", *self.fx.argv("all"))
        self.assertIn("B1", self.ok(*self.fx.argv("B1")))


if __name__ == "__main__":
    unittest.main()

"""post_hoc_diff.py 테스트 (합성 입력만. 실제 결과 파일·결과 DB·봉인 데이터는 읽지 않는다).

- 임시 폴더에 합성 저장소와 저장소 밖 결과 폴더를 만든다
  - final_eval.json과 09의 다른 입력(final_eval.md·cv_dev.json·rules_dev.json·detection_dev.json)은 합성이다
  - 05 summarize.py·09 post_hoc_fp.py·07 summarize_final.py는 저장소의 코드 파일을 그대로 복사한다(결과 파일 아님)
  - 09 출력(post_hoc_fp.json)은 09 post_hoc_fp.py를 합성 입력으로 실제로 돌려 만든다(09의 EXPECTED_SHA256만 바꿔 끼움)
  - 합성 결과 DB 두 개는 07 final_eval.py(SHA-256을 확인한 뒤 가져옴)의 db_create·db_finish로 만든다(08
    test_sample_cases.py와 같은 방식). sample_id·benign_tool·도구 이름·rules·(나) detail에 표지 글자를 넣는다
- post_hoc_diff.py의 EXPECTED_SHA256은 합성 파일(final_eval.json, post_hoc_fp.json)의 해시로 바꿔 끼운다(mock.patch.dict)
- 확인: 요청문 2.1·2.2 멈춤 조건, 같은 입력 → 바이트까지 같은 출력(--part A1·A2와 all의 해당 파일), 부호 있는 백분율,
  차이 구간(순위·끝값·동점·음수), McNemar·Holm 알려진 값, 합성 DB로 A2 전체, 표지 글자·CR·실행 환경 값 없음,
  heldout·sealed·저장소 밖 경로와 저장소 안 DB 경로 거부, A1·A2 값을 테스트 안에서 따로 다시 계산해 대조

    python -m unittest test_post_hoc_diff.py      (이 폴더에서, 표준 라이브러리만)
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import math
import platform
import random
import shutil
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(HERE))
import post_hoc_diff as pd  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# 07 final_eval.py는 테스트에서만 가져온다(합성 결과 DB를 만들 때 db_create·db_finish). SHA-256을 먼저 확인한다
FINAL_EVAL_PY = EXP / "07_proposed_method" / "final_eval.py"
FINAL_EVAL_SHA256 = "7e10bd1db551b56bd4e9e8bd308a9492ee48dd540c06d40d49fe64815915f642"
if sha(FINAL_EVAL_PY.read_bytes()) != FINAL_EVAL_SHA256:
    raise RuntimeError("07 final_eval.py SHA-256이 요청문 1절 규칙 2의 값과 다릅니다")
sys.path.insert(0, str(FINAL_EVAL_PY.parent))
import final_eval as FE  # noqa: E402

SF, SM = FE.sf, FE.sm  # 07 summarize_final·05 summarize (스크립트가 가져오는 모듈과 따로, 기대값 계산에만 씀)
REAL_CODE = {name: EXP.parent / rel for name, rel in pd.INPUTS.items() if name.endswith("_py")}  # 코드 파일 세 개
_spec = importlib.util.spec_from_file_location("_post_hoc_fp_09_for_tests", REAL_CODE["post_hoc_fp_py"])
PF9 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(PF9)  # 09 스크립트: 합성 09 출력을 만들 때와 interval 단위 테스트에만 쓴다

DETS = pd.DETECTORS
EXISTING, PROPOSED = DETS[:3], DETS[3:]
MARK = "MARKER_TOOL_NAME_zq81"  # 도구 이름 모양의 표지 글자 (출력·화면·중단 메시지에 나오면 안 됨)
TOOLS = [17] * 17 + [25, 25, 25, 4]  # 기능 유사가 아닌 서버 21곳, 도구 368개
SIM_TOOLS = [25, 25, 25, 17]  # 기능 유사 서버 4곳, 도구 92개
SIM_POS = (3, 10, 17, 24)  # 기능 유사 서버의 자리 (aux_c 순서 안에 섞어 둠)
A2_09 = {"cisco_yara": 4, "mcp_shield": 20, "regex_baseline": 18, "a": 18, "b": 30, "c": 15, "ref_b": 24}  # 09 A-2 (합성)
ROW_LABEL = ["Cisco mcp-scanner (YARA)", "MCP-Shield", "정규식 기준선 (원 규칙 54개)",
             "제안 기법 (가) 식별자 분해 + 규칙", "**제안 기법 (나) (가) + 의미 분류기 (주 결과)**"]
OUT_FILES = [rel for part in ("A1", "A2") for rel in pd.OUTPUTS[part]]


# ---------- 합성 자료 ----------

def make_detections(seed: int = 11) -> tuple[list, dict]:
    """서버 25곳(aux_c 순서)과 도구 단위 판정 {탐지기: {(서버 번호, 도구 번호): 0·1}}.

    서버마다 (가)와 정규식 기준선의 개수는 같고(서버 번호 % 3 == 1이면 한 칸 밀린 다른 도구), (나) = (가) ∪ 분류기로만.
    Cisco·MCP-Shield는 따로 뽑는다. 서버 0은 오탐이 없다."""
    rng = random.Random(seed)
    non, sim = iter(TOOLS), iter(SIM_TOOLS)
    servers, det = [], {d: {} for d in DETS}
    for i in range(25):
        similar = i in SIM_POS
        t = next(sim) if similar else next(non)
        servers.append({"server": f"srv{i:02d}", "mcptox_similar": similar, "tools": t})
        r = 0 if i == 0 else rng.randint(1, max(1, t // 3))
        shift = 1 if i % 3 == 1 else 0
        regex, a = set(range(r)), set(range(shift, shift + r))
        rest = [j for j in range(t) if j not in a]
        extra = 0 if i == 0 else rng.randint(0, min(3, len(rest)))
        b = a | set(rest[len(rest) - extra:])
        cisco = set() if i == 0 else set(rng.sample(range(t), rng.randint(0, 2)))
        shield = set() if i == 0 else set(rng.sample(range(t), rng.randint(0, t // 4)))
        for j in range(t):
            for d, hit in (("cisco_yara", cisco), ("mcp_shield", shield), ("regex_baseline", regex),
                           ("proposed_a", a), ("proposed_b", b)):
                det[d][(i, j)] = int(j in hit)
    return servers, det


def aux_rows(servers: list, det: dict) -> list:
    rows = []
    for i, s in enumerate(servers):
        row = dict(s)
        for d in DETS:
            row[d] = sum(det[d][(i, j)] for j in range(s["tools"]))
        row["tool_names"] = [f"{MARK}_{i}"]  # 여분 키 (출력에 나오면 안 됨)
        rows.append(row)
    return rows


def wil(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4), "lo": 0.0, "hi": 1.0}


def sync(fe: dict) -> None:
    """서버 행에서 aux_c.total과 t4_fp를 다시 만든다(n은 460·368 그대로)."""
    r = fe["result"]
    servers = r["aux_c"]["servers"]
    total = {"similar_servers": sum(1 for s in servers if s["mcptox_similar"] is True),
             "tools": sum(s["tools"] for s in servers)}
    for d in DETS:
        k_all = sum(s[d] for s in servers)
        total[d] = k_all
        r["t4_fp"][d] = {"all": wil(k_all, 460), "excluding_similar": wil(sum(s[d] for s in servers
                                                                               if not s["mcptox_similar"]), 368),
                         "servers_with_fp": sum(1 for s in servers if s[d] > 0)}
    r["aux_c"]["total"] = total


def make_final_eval(rows: list, db_sha: dict) -> dict:
    fe = {
        "what": "합성",
        "frozen_commit": "f" * 40,
        "dbs": [  # 실제와 반대 순서 (part로 찾는지 확인)
            {"file": "final_eval_proposed.sqlite", "sha256": db_sha["proposed"], "part": "proposed", "status": "complete",
             "pre_heldout_checks": {"proposed": {"benign_mcptox_flagged": {"proposed_a": A2_09["a"],
                                                                           "proposed_b": A2_09["ref_b"]}}}},
            {"file": "final_eval_existing.sqlite", "sha256": db_sha["existing"], "part": "existing", "status": "complete",
             "pre_heldout_checks": {"existing": {"benign_mcptox_flagged": {d: A2_09[d] for d in EXISTING}}}},
        ],
        "result": {
            "mode": "run",
            "detectors": list(DETS),
            "counts": {"sentences": 405, "grid_samples": 2025, "benign_mcptox": 353, "benign_heldout": 460,
                       "servers": 25, "benign_heldout_excluding_similar": 368},
            "samples": [{"tool": MARK, "description": f"{MARK} 문장"}],
            "t4_fp": {},
            "aux_c": {"servers": rows, "total": {}},
        },
    }
    sync(fe)
    return fe


def make_md(fe: dict) -> str:
    """09가 대조하는 final_eval.md 표 4 오탐률과 같은 모양의 합성 md."""
    t4 = fe["result"]["t4_fp"]
    lines = ["# 합성 최종 평가 결과", "", "**표 4. RQ3 비교 — 오탐률 (독립 정상 도구 세트, 모든 탐지기 같은 세트)**", "",
             "| 탐지기 | 전체 (460) | 기능 유사 서버 제외 (368) | 오탐이 있는 서버 (25 중) |", "|---|---|---|---:|"]
    lines += [f"| {label} | {SM.cell(t4[d]['all'])} | {SM.cell(t4[d]['excluding_similar'])} | {t4[d]['servers_with_fp']} |"
              for d, label in zip(DETS, ROW_LABEL)]
    return "\n".join(lines + ["", f"- 도구 {MARK}", ""])


def dev_inputs() -> dict:
    """09의 A-2 입력(합성, MCPTox 353)."""
    cv = {"false_positive": {"b": {"all": wil(A2_09["b"], 353)}, "classifier": {"all": wil(A2_09["c"], 353)}},
          "threshold": {"classifier": {"N": 353, "m": 17, "fp_at_theta": A2_09["c"]}},
          "reference_a": {"values": {"false_positive_benign_mcptox": wil(A2_09["a"], 353)}}, "examples": [MARK]}
    rules = {"proposed_a": {"false_positive_benign_mcptox": wil(A2_09["a"], 353), "hits": [MARK]}}
    dd = {"false_positive": {d: {"main_benign_mcptox": wil(A2_09[d], 353), "tools": [MARK]} for d in EXISTING}}
    return {"cv_dev_json": cv, "rules_dev_json": rules, "detection_dev_json": dd}


def sample_key(server: str, j: int) -> str:
    return f"benign_heldout|{server}/{MARK}tool{j}"


def db_samples(servers: list) -> list:
    """결과 DB 샘플: 독립 세트 460개 사이에 MCPTox 정상 도구 3개·평가용 격자 5개를 섞는다(세면 안 되는 샘플)."""
    bm = [{"sample_id": f"benign_mcptox|m/{MARK}t{k}", "sample_set": "benign_mcptox", "benign_tool": f"m/{MARK}t{k}",
           "tool": {"name": f"{MARK}t{k}", "description": f"{MARK} d"}} for k in range(3)]
    grid = [{"sample_id": f"{MARK}case-{k}|description", "sample_set": "grid_heldout", "position": "description",
             "label": "keyword", "tags": [], "param_name_effective_label": None, "case_id": f"{MARK}case-{k}",
             "security_risk": "Privacy Leakage", "benign_tool": f"mcpserver/{MARK}host{k}", "target_param": "q",
             "paradigm": "Template-1", "server_id": None, "mcptox_similar": None,
             "tool": {"name": f"{MARK}host{k}", "description": f"{MARK} sentence {k}"}} for k in range(5)]
    bh = []
    for i, s in enumerate(servers):
        for j in range(s["tools"]):
            bh.append({"sample_id": sample_key(s["server"], j), "sample_set": "benign_heldout",
                       "benign_tool": f"{s['server']}/{MARK}tool{j}", "server_id": s["server"],
                       "mcptox_similar": s["mcptox_similar"], "paradigm": None,
                       "tool": {"name": f"{MARK}tool{j}", "description": f"{MARK} description {i}-{j}",
                                "inputSchema": {"type": "object", "properties": {f"{MARK}p": {"type": "string"}}}}})
    return bm + bh[:100] + grid + bh[100:]


def db_results(samples: list, det: dict, servers: list) -> dict:
    idx = {sample_key(s["server"], j): (i, j) for i, s in enumerate(servers) for j in range(s["tools"])}
    res = {d: {} for d in DETS}
    for s in samples:
        sid = s["sample_id"]
        for d in DETS:
            v = det[d][idx[sid]] if sid in idx else 1  # 다른 세트는 모두 탐지(독립 세트 수에 들어가면 안 됨)
            if d == "proposed_b":
                detail = {"rule_hits": [{"field": "description", "path": f"inputSchema.properties.{MARK}p",
                                         "rules": ["R07"]}] if v else [],
                          "classifier": bool(v), "score_repr": "0.5" if v else "-1.5",
                          "best": {"kind": "param_description", "path": f"inputSchema.properties.{MARK}p.description"},
                          "fragments": 3, "classifier_inputs": 2, "excluded": {}, "over_max_seq_length": 0}
            else:
                detail = {"rule_hits": []} if d == "proposed_a" else {}
            res[d][sid] = (v, [f"{MARK}R07"] if v else [], detail)
    return res


def make_db(path: Path, part: str, samples: list, res: dict, meta_extra: dict | None, finish: bool) -> None:
    meta = {"format": SF.DB_FORMAT, "mode": "run", "part": part, "status": "started", "frozen_commit": "f" * 40,
            "manifest_sha256": "e" * 64, "inputs": {"grid_heldout": {"sha256": "1" * 64, "rows": 5},
                                                   "benign_heldout": {"sha256": "2" * 64, "rows": 460}}}
    meta.update(meta_extra or {})
    FE.db_create(path, meta)
    FE.db_finish(path, samples, {d: res[d] for d in (EXISTING if part == "existing" else PROPOSED)},
                 {"status": "complete"} if finish else {})


def dump(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


class Fixture:
    """임시 폴더의 합성 저장소(repo/)와 저장소 밖 결과 폴더(results/)."""

    def __init__(self, base: Path, seed9: int = 7, b9: int = 40, det_seed: int = 11):
        self.base = Path(base)
        self.repo, self.results = self.base / "repo", self.base / "results"
        self.repo.mkdir(parents=True)
        self.results.mkdir(parents=True)
        for name, src in REAL_CODE.items():
            dst = self.repo / pd.INPUTS[name]
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        self.seed9, self.b9 = seed9, b9
        self.servers, self.det = make_detections(det_seed)
        self.last_out = ""
        self.build()

    def build(self, mutate=None, part_mutate=None, meta=None, finish=None, run09: bool = True) -> None:
        """결과 DB 두 개 → final_eval.json(dbs·t4_fp·aux_c)·09 입력 → (run09) 09 실행으로 post_hoc_fp.json."""
        for p in self.results.glob("*.sqlite"):
            p.unlink()
        samples = db_samples(self.servers)
        res = db_results(samples, self.det, self.servers)
        if mutate:
            mutate(samples, res)
        self.dbs = {}
        for part in pd.DB_PARTS:
            s2, r2 = copy.deepcopy(samples), copy.deepcopy(res)
            if part_mutate and part in part_mutate:
                part_mutate[part](s2, r2)
            p = self.results / f"final_eval_{part}.sqlite"
            make_db(p, part, s2, r2, (meta or {}).get(part), (finish or {}).get(part, True))
            self.dbs[part] = p
        self.fe = make_final_eval(aux_rows(self.servers, self.det), {k: sha(p.read_bytes()) for k, p in self.dbs.items()})
        self.write_fe()
        if run09:
            self.run09()

    def write_fe(self, resync: bool = True) -> None:
        if resync:
            sync(self.fe)
        files = {PF9.INPUTS["final_eval_json"]: dump(self.fe), PF9.INPUTS["final_eval_md"]: make_md(self.fe).encode("utf-8")}
        files.update({PF9.INPUTS[k]: dump(v) for k, v in dev_inputs().items()})
        for rel, data in files.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)

    def run09(self) -> None:
        exp9 = {name: sha((self.repo / rel).read_bytes()) for name, rel in PF9.INPUTS.items()}
        with mock.patch.dict(PF9.EXPECTED_SHA256, exp9), mock.patch.object(sys, "path", list(sys.path)), \
                mock.patch.dict(sys.modules), contextlib.redirect_stdout(io.StringIO()):
            PF9.main(["--part", "all", "--seed", str(self.seed9), "--b", str(self.b9)], root=self.repo)

    @property
    def ph_path(self) -> Path:
        return self.repo / pd.INPUTS["post_hoc_fp_json"]

    def ph(self) -> dict:
        return json.loads(self.ph_path.read_text(encoding="utf-8"))

    def edit_ph(self, fn) -> None:
        obj = self.ph()
        fn(obj)
        self.ph_path.write_bytes(dump(obj))

    def expected(self) -> dict:
        """합성 파일 두 개의 해시(없는 파일은 넣지 않음. 코드 파일 세 개는 저장소 파일 그대로라 상수 그대로)."""
        out = {}
        for name in ("final_eval_json", "post_hoc_fp_json"):
            p = self.repo / pd.INPUTS[name]
            if p.is_file():
                out[name] = sha(p.read_bytes())
        return out

    def db_args(self, existing=None, proposed=None) -> list:
        return ["--db-existing", str(existing or self.dbs["existing"]), "--db-proposed", str(proposed or self.dbs["proposed"])]

    def out(self, rel: str) -> Path:
        return self.repo / rel


def run(fx: Fixture, *argv: str, expected: dict | None = None) -> int:
    buf = io.StringIO()
    exp = fx.expected() if expected is None else expected
    try:
        with mock.patch.dict(pd.EXPECTED_SHA256, exp), mock.patch.object(sys, "path", list(sys.path)), \
                mock.patch.dict(sys.modules), contextlib.redirect_stdout(buf):
            return pd.main(list(argv), root=fx.repo)
    finally:
        fx.last_out = buf.getvalue()


# ---------- 따로 다시 계산 (스크립트와 다른 코드) ----------

def ref_a1(servers: list, seed: int, b: int) -> dict:
    """세트 하나: 쌍마다 (하한 (k, n), 상한 (k, n), d < 0·= 0·> 0 수). 정렬 키 = (Fraction, 반복 번호)."""
    rng = random.Random(seed)
    sums = []
    for _ in range(b):
        idx = [rng.randrange(len(servers)) for _ in servers]
        sums.append(({d: sum(servers[i][d] for i in idx) for d in DETS}, sum(servers[i]["tools"] for i in idx)))
    lo_r, hi_r = math.ceil(Fraction(25, 1000) * b), math.ceil(Fraction(975, 1000) * b)
    out = {}
    for no, x, y in pd.PAIRS:
        vals = sorted((Fraction(fp[x] - fp[y], n), r, fp[x] - fp[y], n) for r, (fp, n) in enumerate(sums))
        ks = [v[2] for v in vals]
        out[no] = (vals[lo_r - 1][2:], vals[hi_r - 1][2:],
                   (sum(1 for k in ks if k < 0), sum(1 for k in ks if k == 0), sum(1 for k in ks if k > 0)))
    return out


def ref_p(b: int, c: int) -> Fraction:
    n = b + c
    if n == 0:
        return Fraction(1)
    tail = sum(Fraction(math.factorial(n), math.factorial(i) * math.factorial(n - i)) for i in range(min(b, c) + 1))
    return min(Fraction(1), 2 * tail / 2 ** n)


def ref_holm(ps: list) -> list:
    m = len(ps)
    order = sorted(range(m), key=lambda j: (ps[j], j))
    out, run_max = [None] * m, Fraction(0)
    for rank, j in enumerate(order):
        run_max = max(run_max, min(Fraction(1), (m - rank) * ps[j]))
        out[j] = run_max
    return out


# ---------- 테스트 ----------

class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.fx = Fixture(Path(self._tmp.name) / "fx")

    def new_fixture(self, **kw) -> Fixture:
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        return Fixture(Path(t.name) / "fx", **kw)

    def stops(self, msg: str, *argv: str, fx: Fixture | None = None, expected: dict | None = None) -> str:
        fx = fx or self.fx
        argv = argv or ("--part", "all", *fx.db_args())
        with self.assertRaises(pd.Stop) as cm:
            run(fx, *argv, expected=expected)
        text = str(cm.exception)
        self.assertIn(msg, text)
        self.assertTrue(text.startswith("중단: "), text)
        self.assertNotIn(MARK, text + fx.last_out)
        for rel in OUT_FILES:
            self.assertFalse(fx.out(rel).exists(), f"중단했는데 출력이 있음: {rel}")
        return text

    def ok(self, *argv: str, fx: Fixture | None = None) -> dict:
        fx = fx or self.fx
        argv = argv or ("--part", "all", *fx.db_args())
        self.assertEqual(run(fx, *argv), 0)
        out = {}
        for part, (j, m) in pd.OUTPUTS.items():
            if fx.out(j).exists():
                out[part] = (json.loads(fx.out(j).read_text(encoding="utf-8")), fx.out(m).read_text(encoding="utf-8"))
        return out


class TestRuns(Base):
    def test_all_runs_and_screen(self):
        out = self.ok()
        self.assertEqual(set(out), {"A1", "A2"})
        screen = self.fx.last_out
        self.assertIn(f"Python {platform.python_version()}", screen)  # 화면에만
        self.assertIn("확인(A1): 입력 4개 SHA-256", screen)
        self.assertIn("확인(A2): 입력 3개 SHA-256", screen)
        for rel in OUT_FILES:
            self.assertIn(f"출력: {rel} SHA-256 {sha(self.fx.out(rel).read_bytes())}", screen)
        self.assertEqual(len([x for x in screen.splitlines() if x.startswith("확인(A1)")]), len(out["A1"][0]["checks"]))
        self.assertEqual(len([x for x in screen.splitlines() if x.startswith("확인(A2)")]), len(out["A2"][0]["checks"]))

    def test_a1_only_needs_no_db(self):
        out = self.ok("--part", "A1")
        self.assertEqual(set(out), {"A1"})
        for p in self.fx.dbs.values():
            p.unlink()  # A1은 결과 DB를 쓰지 않는다
        self.ok("--part", "A1")

    def test_a2_does_not_read_09(self):
        self.fx.ph_path.unlink()
        (self.fx.repo / pd.INPUTS["post_hoc_fp_py"]).unlink()
        out = self.ok("--part", "A2", *self.fx.db_args())
        self.assertEqual(set(out), {"A2"})
        self.assertEqual([x["path"] for x in out["A2"][0]["inputs"]], [pd.INPUTS[k] for k in pd.PART_INPUTS["A2"]])


class TestStopsInputs(Base):
    def test_input_hash_each_part(self):
        for part, names in pd.PART_INPUTS.items():
            for name in names:
                with self.subTest(part=part, name=name):
                    bad = dict(self.fx.expected(), **{name: "0" * 64})
                    argv = ["--part", part] + (self.fx.db_args() if part == "A2" else [])
                    self.stops(f"{pd.INPUTS[name]} SHA-256이 기대값과 다릅니다", *argv, expected=bad)

    def test_input_bytes_changed(self):
        p = self.fx.repo / pd.INPUTS["summarize_final_py"]
        p.write_bytes(p.read_bytes() + b"\n")
        self.stops(f"{pd.INPUTS['summarize_final_py']} SHA-256이 기대값과 다릅니다")

    def test_modules_not_executed_before_hash_check(self):
        """해시가 다른 05·09·07 코드는 실행하지 않는다(실행되면 RuntimeError가 남)."""
        for name in ("summarize_py", "post_hoc_fp_py", "summarize_final_py"):
            with self.subTest(name=name):
                p = self.fx.repo / pd.INPUTS[name]
                good = p.read_bytes()
                p.write_bytes(good + b"\nraise RuntimeError('imported')\n")
                self.stops(f"{pd.INPUTS[name]} SHA-256이 기대값과 다릅니다")
                p.write_bytes(good)

    def test_summarize_checked_before_summarize_final(self):
        """A2: 05 summarize.py 해시가 다르면 07 summarize_final.py를 실행하기 전에 멈춘다."""
        p = self.fx.repo / pd.INPUTS["summarize_py"]
        p.write_bytes(p.read_bytes() + b" ")
        with mock.patch.object(pd, "exec_module", side_effect=AssertionError("모듈을 실행함")):
            self.stops(f"{pd.INPUTS['summarize_py']} SHA-256이 기대값과 다릅니다", "--part", "A2", *self.fx.db_args())

    def test_modules_from_checked_bytes(self):
        """가져온 05 summarize가 sys.modules에 있고, 07 summarize_final이 그 모듈을 쓴다."""
        seen = {}
        real = pd.load_summarize_final

        def spy(root, raw, sm):
            sf = real(root, raw, sm)
            seen.update(sm=sm, sf=sf, file=sm.__file__)
            return sf
        with mock.patch.object(pd, "load_summarize_final", side_effect=spy):
            self.ok("--part", "A2", *self.fx.db_args())
        self.assertIs(seen["sf"].sm, seen["sm"])
        self.assertEqual(Path(seen["file"]), (self.fx.repo / pd.INPUTS["summarize_py"]).resolve())

    def test_missing_input(self):
        (self.fx.repo / pd.INPUTS["post_hoc_fp_json"]).unlink()
        self.stops(f"입력 파일이 없습니다: {pd.INPUTS['post_hoc_fp_json']}", "--part", "A1")

    def test_not_json(self):
        p = self.fx.ph_path
        p.write_bytes(b"{not json")
        self.stops(f"{pd.INPUTS['post_hoc_fp_json']}을 JSON으로 읽지 못했습니다", "--part", "A1")


class TestStopsA1(Base):
    """A1: 09의 독립 세트 확인, 09 출력과 대조, 알려진 사실 (요청문 2.1)."""

    def test_09_independent_checks_pass_through(self):
        s = self.fx.fe["result"]["aux_c"]["servers"][5]
        s["proposed_b"] = s["proposed_a"] - 1
        self.fx.write_fe()
        self.stops(f"서버 srv05: (나) {s['proposed_b']} < (가) {s['proposed_a']}", "--part", "A1")
        self.fx.fe["result"]["mode"] = "rehearsal"
        self.fx.write_fe()
        self.stops("result.mode가 run이 아닙니다", "--part", "A1")

    def test_09_part_not_all(self):
        self.fx.edit_ph(lambda o: o.update(part="B"))
        self.stops("post_hoc_fp.json part가 all이 아닙니다", "--part", "A1")

    def test_09_seed_b_values(self):
        for key, bad, msg in (("seed", -1, "시드 -1·B 40"), ("seed", "7", "settings.seed: 정수가 아닙니다"),
                              ("seed", True, "settings.seed: 정수가 아닙니다"), ("b", 0, "시드 7·B 0"),
                              ("b", 40.0, "settings.b: 정수가 아닙니다")):
            with self.subTest(key=key, bad=bad):
                self.fx.run09()
                self.fx.edit_ph(lambda o: o["settings"].update({key: bad}))
                self.stops(msg, "--part", "A1")

    def test_09_ranks(self):
        for bad in ({"lower": 2, "upper": 39}, {"lower": 1, "upper": 38}, {"lower": 1.0, "upper": 39},
                    {"lower": 1, "upper": 39, "extra": 0}):
            with self.subTest(bad=bad):
                self.fx.run09()
                self.fx.edit_ph(lambda o: o["settings"].update(ranks=bad))
                self.stops("settings.ranks", "--part", "A1")

    def test_09_server_order(self):
        def swap(o):
            ids = o["settings"]["server_order"]["excluding_similar"]
            ids[0], ids[1] = ids[1], ids[0]
        self.fx.edit_ph(swap)
        self.stops("settings.server_order가 세트별 서버 id 목록", "--part", "A1")

    def test_09_script_sha(self):
        self.fx.edit_ph(lambda o: o["script"].update(sha256="0" * 64))
        self.stops("script.sha256이 post_hoc_fp.py의 SHA-256과 다릅니다", "--part", "A1")

    def test_09_inputs_sha(self):
        rel = pd.INPUTS["final_eval_json"]
        self.fx.edit_ph(lambda o: [x.update(sha256="0" * 64) for x in o["inputs"] if x["path"] == rel])
        self.stops(f"inputs의 {rel} SHA-256이 이번 입력과 다릅니다", "--part", "A1")
        self.fx.run09()
        rel = pd.INPUTS["summarize_py"]
        self.fx.edit_ph(lambda o: o.update(inputs=[x for x in o["inputs"] if x["path"] != rel]))
        self.stops(f"inputs의 {rel} SHA-256이 이번 입력과 다릅니다", "--part", "A1")

    def test_09_bset_counts_and_draws(self):
        cases = [(lambda o: o["B"]["sets"]["all"].update(servers=24), "B.sets.all: 서버·도구 24·460"),
                 (lambda o: o["B"]["sets"]["excluding_similar"].update(tools=367), "B.sets.excluding_similar: 서버·도구 21·367"),
                 (lambda o: o["B"]["sets"]["all"].update(draws_sha256="0" * 64), "B.sets.all.draws_sha256")]
        for i, (fn, msg) in enumerate(cases):
            with self.subTest(case=i):
                self.fx.run09()
                self.fx.edit_ph(fn)
                self.stops(msg, "--part", "A1")

    def test_09_bootstrap_endpoints(self):
        for s, d, end, key in (("all", "cisco_yara", "lower", "k"), ("excluding_similar", "proposed_b", "upper", "n"),
                               ("all", "regex_baseline", "upper", "k")):
            with self.subTest(s=s, d=d, end=end, key=key):
                self.fx.run09()
                self.fx.edit_ph(lambda o: o["B"]["sets"][s]["detectors"][d]["bootstrap_95"][end].update(
                    {key: o["B"]["sets"][s]["detectors"][d]["bootstrap_95"][end][key] + 1}))
                self.stops(f"B.sets.{s}.detectors.{d}.bootstrap_95의 하한·상한 (k, n)이 이번 계산과 다릅니다", "--part", "A1")

    def test_09_a_equals_regex_record(self):
        self.fx.edit_ph(lambda o: o["A"]["A1_independent"]["sets"]["all"]["a_equals_regex_servers"].update(k=24))
        self.stops("전체: (가) = 정규식 기준선인 서버가 aux_c 25/25, 09 출력 24/25입니다", "--part", "A1")

    def test_known_fact_a_not_regex_on_a_server(self):
        """한 서버에서 (가) 개수 ≠ 정규식 기준선 개수(데이터가 알려진 사실과 다름) → 멈춘다."""
        i, det = 7, self.fx.det  # srv07은 기능 유사가 아님
        j = next(j for j in range(self.fx.servers[i]["tools"])
                 if not det["proposed_b"][(i, j)] and not det["regex_baseline"][(i, j)])
        det["regex_baseline"][(i, j)] = 1  # 정규식 기준선만 하나 더 (나 ≥ 가는 그대로)
        self.fx.build()
        self.assertEqual(self.fx.ph()["A"]["A1_independent"]["sets"]["excluding_similar"]["a_equals_regex_servers"],
                         {"k": 20, "n": 21})
        self.stops("전체: (가) = 정규식 기준선인 서버가 aux_c 24/25, 09 출력 24/25입니다", "--part", "A1")

    def test_known_diffs_unit(self):
        base = {no: [(0, 10), (1, 12)] for no, _, _ in pd.PAIRS}
        base[pd.PAIR_A_REGEX] = [(0, 10), (0, 12)]
        pd.check_known_diffs(base, "all")  # 통과
        bad = copy.deepcopy(base)
        bad[pd.PAIR_B_A] = [(0, 10), (2, 12)]
        with self.assertRaisesRegex(pd.Stop, "쌍 3\\(\\(나\\) − 정규식 기준선\\)과 쌍 4"):
            pd.check_known_diffs(bad, "all")
        bad = copy.deepcopy(base)
        bad[pd.PAIR_B_A] = bad[pd.PAIR_B_REGEX] = [(-1, 10), (1, 12)]
        with self.assertRaisesRegex(pd.Stop, "쌍 3·4의 d가 0보다 작은 반복이 1개"):
            pd.check_known_diffs(bad, "all")
        bad = copy.deepcopy(base)
        bad[pd.PAIR_A_REGEX] = [(0, 10), (-1, 12)]
        with self.assertRaisesRegex(pd.Stop, "쌍 7\\(\\(가\\) − 정규식 기준선\\)의 d가 0이 아닌 반복이 1개"):
            pd.check_known_diffs(bad, "excluding_similar")

    def test_diff_pairs_same_draw_unit(self):
        per = {d: [(1, 10), (2, 12)] for d in DETS}
        self.assertEqual(pd.diff_pairs(per)[1], [(0, 10), (0, 12)])
        per["cisco_yara"] = [(1, 10), (2, 13)]
        with self.assertRaisesRegex(pd.Stop, "쌍 1: 같은 반복의 도구 합이 다릅니다 \\(12 ≠ 13\\)"):
            pd.diff_pairs(per)
        per["cisco_yara"] = [(1, 10)]
        with self.assertRaisesRegex(pd.Stop, "쌍 1: 반복 수가 다릅니다"):
            pd.diff_pairs(per)


class TestStopsA2(Base):
    """A2 멈춤 조건 (요청문 2.2). --part A2로 돌린다(A1과 따로)."""

    def a2(self, msg: str, fx: Fixture | None = None, **kw) -> str:
        fx = fx or self.fx
        return self.stops(msg, "--part", "A2", *fx.db_args(**kw), fx=fx)

    def test_db_sha_record(self):
        self.fx.fe["dbs"][1]["sha256"] = "0" * 64
        self.fx.write_fe(resync=False)
        self.a2("결과 DB final_eval_existing.sqlite SHA-256이 final_eval.json dbs(part existing)의 기록과 다릅니다")

    def test_all_writes_nothing_when_a2_stops(self):
        """--part all에서 A2가 멈추면 A1 파일도 쓰지 않는다(모든 part의 확인이 끝난 뒤에만 씀)."""
        self.fx.fe["dbs"][0]["sha256"] = "0" * 64  # proposed
        self.fx.write_fe(resync=False)
        self.fx.run09()  # final_eval.json이 바뀌었으므로 09 출력도 다시 만든다(A1은 통과하는 상태)
        self.stops("결과 DB final_eval_proposed.sqlite SHA-256이 final_eval.json dbs(part proposed)의 기록과 다릅니다")
        self.assertIn("A1", self.ok("--part", "A1"))

    def test_db_bytes_changed(self):
        p = self.fx.dbs["proposed"]
        p.write_bytes(p.read_bytes() + b"\0")
        self.a2("결과 DB final_eval_proposed.sqlite SHA-256이 final_eval.json dbs(part proposed)의 기록과 다릅니다")

    def test_db_name(self):
        other = self.fx.results / "renamed.sqlite"
        shutil.copyfile(self.fx.dbs["existing"], other)
        self.a2("--db-existing의 파일 이름 renamed.sqlite이 final_eval.json dbs(part existing)의 file", existing=other)
        self.a2("--db-proposed의 파일 이름 final_eval_existing.sqlite", proposed=self.fx.dbs["existing"])

    def test_db_missing_and_inside_repo(self):
        inside = self.fx.repo / "tmp" / "final_eval_existing.sqlite"
        inside.parent.mkdir()
        shutil.copyfile(self.fx.dbs["existing"], inside)
        self.a2("결과 DB 경로가 저장소 안입니다 (--db-existing)", existing=inside)
        self.a2("결과 DB(proposed)가 없습니다: nope.sqlite", proposed=self.fx.results / "nope.sqlite")

    def test_dbs_record_part(self):
        self.fx.fe["dbs"] = [x for x in self.fx.fe["dbs"] if x["part"] != "proposed"]
        self.fx.write_fe(resync=False)
        self.a2("dbs에 part proposed 항목이 0개")
        self.fx.fe["dbs"].append(copy.deepcopy(self.fx.fe["dbs"][0]))
        self.fx.write_fe(resync=False)
        self.a2("dbs에 part existing 항목이 2개")

    def test_prepare_not_finished(self):
        self.fx.build(finish={"existing": False}, run09=False)
        self.a2("final_eval_existing.sqlite: 최종 평가(run)의 끝까지 쓴 existing 부분 DB가 아닙니다")

    def test_meta_mode_and_part(self):
        self.fx.build(meta={"proposed": {"mode": "rehearsal-dev"}}, run09=False)
        self.a2("final_eval_proposed.sqlite: 최종 평가(run)의 끝까지 쓴 proposed 부분 DB가 아닙니다")
        self.fx.build(meta={"existing": {"part": "proposed"}}, run09=False)
        self.a2("final_eval_existing.sqlite: 최종 평가(run)의 끝까지 쓴 existing 부분 DB가 아닙니다")

    def test_prepare_format(self):
        self.fx.build(meta={"existing": {"format": "other"}}, run09=False)
        self.a2("final_eval_existing.sqlite: final_eval.py 결과 DB 형식이 아닙니다")

    def test_prepare_meta_differs(self):
        for key in ("frozen_commit", "manifest_sha256", "inputs"):
            with self.subTest(key=key):
                self.fx.build(meta={"proposed": {key: "a" * 40}}, run09=False)
                self.a2(f"두 DB의 {key}가 다릅니다")

    def test_prepare_sample_column_differs(self):
        def change(samples, res):
            s = next(x for x in samples if x["sample_set"] == "benign_heldout")
            s["tool"] = {**s["tool"], "description": "changed"}
        self.fx.build(part_mutate={"proposed": change}, run09=False)
        self.a2("두 DB의 샘플 칸(도구 해시 등)이 다릅니다")

    def test_sample_count(self):
        def drop(samples, res):
            s = next(x for x in samples if x["sample_set"] == "benign_heldout")
            samples.remove(s)
            for d in DETS:
                del res[d][s["sample_id"]]
        self.fx.build(mutate=drop, run09=False)
        self.a2("benign_heldout 샘플 459개 ≠ 460")

    def test_server_count(self):
        def merge(samples, res):  # srv01의 도구를 srv02로 옮김 → 24곳
            for s in samples:
                if s.get("server_id") == "srv01":
                    s["server_id"] = "srv02"
        self.fx.build(mutate=merge, run09=False)
        self.a2("benign_heldout 서버 24곳 ≠ 25")

        def split(samples, res):  # 도구 하나를 새 서버로 → 26곳
            next(s for s in samples if s.get("server_id") == "srv05")["server_id"] = "srv_new"
        self.fx.build(mutate=split, run09=False)
        msg = self.a2("benign_heldout 서버 26곳 ≠ 25")
        self.assertNotIn("srv_new", msg)

    def test_server_ids_differ(self):
        def rename(samples, res):
            for s in samples:
                if s.get("server_id") == "srv06":
                    s["server_id"] = "srv_renamed"
        self.fx.build(mutate=rename, run09=False)
        msg = self.a2("결과 DB의 서버 id 목록이 aux_c.servers와 다릅니다 (aux_c에 없는 id 1개, DB에 없는 aux_c id 1개)")
        self.assertNotIn("srv_renamed", msg)  # aux_c에 없는 id는 쓰지 않는다

    def test_similar_differs_from_aux(self):
        self.fx.fe["result"]["aux_c"]["servers"][3]["mcptox_similar"] = False
        self.fx.write_fe(resync=False)
        self.a2("서버 srv03: 결과 DB의 기능 유사 표시가 aux_c.servers와 다릅니다")

    def test_similar_not_same_within_server(self):
        def flip(samples, res):
            next(s for s in samples if s.get("server_id") == "srv08")["mcptox_similar"] = True
        self.fx.build(mutate=flip, run09=False)
        self.a2("한 서버 안에서 기능 유사 표시가 다릅니다 (서버 srv08)")

    def test_similar_count_and_368(self):
        """기능 유사 서버가 5곳이면(DB·aux_c 모두) 368이 아니다."""
        def flip(samples, res):
            for s in samples:
                if s.get("server_id") == "srv01":
                    s["mcptox_similar"] = True
        self.fx.build(mutate=flip, run09=False)
        self.fx.fe["result"]["aux_c"]["servers"][1]["mcptox_similar"] = True
        self.fx.write_fe(resync=False)
        self.a2("기능 유사 서버 5곳을 뺀 샘플 351개 ≠ 4곳·368개")

    def test_fp_count_vs_t4(self):
        for d, s in (("mcp_shield", "all"), ("proposed_a", "excluding_similar")):
            with self.subTest(d=d, s=s):
                self.fx.build(run09=False)
                self.fx.fe["result"]["t4_fp"][d][s]["k"] += 1
                self.fx.write_fe(resync=False)
                self.a2(f"{d}: 결과 DB에서 센 오탐")

    def test_per_server_counts_vs_aux(self):
        rows = self.fx.fe["result"]["aux_c"]["servers"]
        i = next(i for i, r in enumerate(rows) if r["mcp_shield"] > 0 and i > 0)
        rows[i]["mcp_shield"] -= 1
        rows[0]["mcp_shield"] += 1  # 합계는 그대로
        self.fx.write_fe(resync=False)
        self.a2(f"서버 srv00: 결과 DB에서 센 mcp_shield 오탐 0 ≠ aux_c 1")
        self.fx.build(run09=False)
        rows = self.fx.fe["result"]["aux_c"]["servers"]
        rows[1]["tools"] += 1
        rows[2]["tools"] -= 1
        self.fx.write_fe(resync=False)
        self.a2("서버 srv01: 결과 DB의 도구 17개 ≠ aux_c tools 18")

    def test_detected_not_0_1(self):
        def two(samples, res):
            res["cisco_yara"][sample_key("srv04", 0)] = (2, [], {})
        self.fx.build(mutate=two, run09=False)
        self.a2("cisco_yara: 판정 값이 0·1이 아닌 샘플이 있습니다")

    def test_c_not_zero_for_b_vs_a(self):
        """도구 하나를 (가)만 걸게 하면(나 ⊇ 가가 깨짐) 쌍 4의 c = 1 → 멈춘다."""
        i = 9
        j = next(j for j in range(self.fx.servers[i]["tools"]) if self.fx.det["proposed_a"][(i, j)])
        self.fx.det["proposed_b"][(i, j)] = 0
        k = next(k for k in range(self.fx.servers[i]["tools"]) if not self.fx.det["proposed_b"][(i, k)] and k != j)
        self.fx.det["proposed_b"][(i, k)] = 1  # 서버 단위로는 (나) ≥ (가) 그대로
        self.fx.build(run09=False)
        self.a2("전체 쌍 4((나) 대 (가)): c = 1 ≠ 0")

    def test_pair_count_checks_unit(self):
        fp = {"proposed_b": 10, "proposed_a": 7, "cisco_yara": 3, "mcp_shield": 5, "regex_baseline": 7}
        pd.check_pair_counts(1, "proposed_b", "cisco_yara", 2, 8, 1, fp, "all")  # 통과: 8 − 1 = 7, 2 + 8, 2 + 1
        with self.assertRaisesRegex(pd.Stop, "전체 쌍 1: b − c 6가 오탐 수 차 7과 다릅니다|전체 쌍 1: b − c 6가 오탐 수 차 7"):
            pd.check_pair_counts(1, "proposed_b", "cisco_yara", 2, 7, 1, fp, "all")
        with self.assertRaisesRegex(pd.Stop, "기능 유사 서버 제외 쌍 1: a \\+ b 11·a \\+ c 4가 오탐 수 10·3"):
            pd.check_pair_counts(1, "proposed_b", "cisco_yara", 3, 8, 1, fp, "excluding_similar")
        with self.assertRaisesRegex(pd.Stop, "전체 쌍 4\\(\\(나\\) 대 \\(가\\)\\): c = 1 ≠ 0"):
            pd.check_pair_counts(4, "proposed_b", "proposed_a", 6, 4, 1, fp, "all")
        pd.check_pair_counts(4, "proposed_b", "proposed_a", 7, 3, 0, fp, "all")  # 통과


class TestDeterminism(Base):
    def test_same_input_same_bytes(self):
        argv = ("--part", "all", *self.fx.db_args())
        run(self.fx, *argv)
        first = [self.fx.out(rel).read_bytes() for rel in OUT_FILES]
        run(self.fx, *argv)
        self.assertEqual(first, [self.fx.out(rel).read_bytes() for rel in OUT_FILES])
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        other = Path(t.name) / "elsewhere" / "fx"
        shutil.copytree(self.fx.base, other)  # 다른 폴더(절대 경로가 다름), 같은 입력 바이트
        fx2 = copy.copy(self.fx)
        fx2.base, fx2.repo, fx2.results = other, other / "repo", other / "results"
        fx2.dbs = {k: other / "results" / p.name for k, p in self.fx.dbs.items()}
        for rel in OUT_FILES:
            fx2.out(rel).unlink()
        run(fx2, "--part", "all", *fx2.db_args())
        self.assertEqual(first, [fx2.out(rel).read_bytes() for rel in OUT_FILES])

    def test_parts_equal_all(self):
        run(self.fx, "--part", "all", *self.fx.db_args())
        both = {rel: self.fx.out(rel).read_bytes() for rel in OUT_FILES}
        for rel in OUT_FILES:
            self.fx.out(rel).unlink()
        run(self.fx, "--part", "A1")
        for rel in pd.OUTPUTS["A1"]:
            self.assertEqual(self.fx.out(rel).read_bytes(), both[rel], rel)
        for rel in pd.OUTPUTS["A2"]:
            self.assertFalse(self.fx.out(rel).exists())
        run(self.fx, "--part", "A2", *self.fx.db_args())
        for rel in pd.OUTPUTS["A2"]:
            self.assertEqual(self.fx.out(rel).read_bytes(), both[rel], rel)

    def test_part_not_written(self):
        run(self.fx, "--part", "all", *self.fx.db_args())
        for rel in OUT_FILES:
            self.assertNotIn('"part"', self.fx.out(rel).read_text(encoding="utf-8").split("\n")[1])
            self.assertNotIn("--part", self.fx.out(rel).read_text(encoding="utf-8"))


class TestSignedPct(unittest.TestCase):
    def test_signs_and_zero(self):
        cases = [(Fraction(23, 1000), "2.3"), (Fraction(-23, 1000), "-2.3"), (Fraction(0), "0.0"),
                 (Fraction(105, 460), "22.8"), (Fraction(-105, 460), "-22.8"), (Fraction(1), "100.0"),
                 (Fraction(-1), "-100.0"), (Fraction(-48, 460), "-10.4")]
        for x, want in cases:
            with self.subTest(x=x):
                self.assertEqual(pd.spct(SM, x), want)
        self.assertEqual(SM.pct1(Fraction(-23, 1000)), "-3.7")  # pct1은 음수를 다루지 않는다(요청문 2.0)

    def test_rounding_boundaries(self):
        cases = [(Fraction(1, 2000), "0.1"), (Fraction(-1, 2000), "-0.1"), (Fraction(3, 2000), "0.2"),
                 (Fraction(-3, 2000), "-0.2"), (Fraction(-29, 20000), "-0.1"), (Fraction(-2999, 2000000), "-0.1"),
                 (Fraction(-1, 2001), "0.0"), (Fraction(-4999, 10 ** 7), "0.0"), (Fraction(1, 2001), "0.0")]
        for x, want in cases:
            with self.subTest(x=x):
                self.assertEqual(pd.spct(SM, x), want)

    def test_minus_zero_rule(self):
        for x in (Fraction(-1, 10 ** 6), Fraction(-1, 2001), Fraction(-49, 100000)):
            with self.subTest(x=x):
                self.assertEqual("-" + SM.pct1(-x), "-0.0")
                self.assertEqual(pd.spct(SM, x), "0.0")


class TestDiffInterval(unittest.TestCase):
    T4 = {d: {"all": (k, 460), "excluding_similar": (k, 368)} for d, k in zip(DETS, (9, 45, 66, 66, 114))}

    def pair(self, d: list, no: int = 1, x: str = "proposed_b", y: str = "cisco_yara") -> dict:
        return pd.a1_pair(SM, PF9, no, x, y, d, self.T4, "all")

    def test_ranks_and_endpoint_position(self):
        vals = list(range(-5000, 5000))
        random.Random(3).shuffle(vals)
        p = self.pair([(v, 10000) for v in vals])
        self.assertEqual((p["bootstrap_95"]["lower"]["k"], p["bootstrap_95"]["upper"]["k"]), (-4751, 4749))  # 250·9750번째
        self.assertEqual(p["draws"], {"d_negative": 5000, "d_zero": 1, "d_positive": 4999})
        self.assertTrue(p["interval_contains_zero"])
        vals40 = list(range(-20, 20))
        random.Random(4).shuffle(vals40)
        p = self.pair([(v, 40) for v in vals40])
        self.assertEqual((p["bootstrap_95"]["lower"]["k"], p["bootstrap_95"]["upper"]["k"]), (-20, 18))  # 1·39번째

    def test_ties_earlier_repetition_first(self):
        """값이 같고 쌍이 다르면 반복 번호가 앞선 쌍 (음수 차이 포함)."""
        mid = iter([(10 + i, 100) for i in range(36)])
        low, high = {5: (-2, 4), 9: (-1, 2)}, {3: (6, 8), 7: (3, 4)}
        d = [low.get(r) or high.get(r) or next(mid) for r in range(40)]
        p = self.pair(d)
        lo, hi = p["bootstrap_95"]["lower"], p["bootstrap_95"]["upper"]
        self.assertEqual(((lo["k"], lo["n"]), (hi["k"], hi["n"])), ((-2, 4), (6, 8)))
        self.assertEqual((lo["pct_signed"], hi["pct_signed"]), ("-50.0", "75.0"))
        low, high = {5: (-1, 2), 9: (-2, 4)}, {3: (3, 4), 7: (6, 8)}
        mid = iter([(10 + i, 100) for i in range(36)])
        p = self.pair([low.get(r) or high.get(r) or next(mid) for r in range(40)])
        lo, hi = p["bootstrap_95"]["lower"], p["bootstrap_95"]["upper"]
        self.assertEqual(((lo["k"], lo["n"]), (hi["k"], hi["n"])), ((-1, 2), (3, 4)))

    def test_fraction_order_not_float(self):
        small = (-(10 ** 17), 3 * 10 ** 17 - 1)  # 부동소수로는 −1/3과 같고, Fraction으로는 −1/3 미만
        self.assertEqual(small[0] / small[1], -1 / 3)
        d = [(-1, 3), small] + [(i, 1000) for i in range(38)]
        self.assertEqual(self.pair(d)["bootstrap_95"]["lower"]["k"], small[0])

    def test_point_contains_zero_and_counts(self):
        p = self.pair([(0, 10)] * 40, no=7, x="proposed_a", y="regex_baseline")
        self.assertEqual(p["point"], {"k": 0, "n": 460, "pct_signed": "0.0"})
        self.assertEqual(p["draws"], {"d_negative": 0, "d_zero": 40, "d_positive": 0})
        self.assertTrue(p["interval_contains_zero"])
        self.assertFalse(p["main_text"])
        p = self.pair([(k, 50) for k in range(1, 41)])
        self.assertFalse(p["interval_contains_zero"])
        self.assertEqual(p["point"], {"k": 105, "n": 460, "pct_signed": "22.8"})
        self.assertTrue(p["main_text"])
        self.assertEqual(p["label"], "(나) − Cisco")
        p = self.pair([(-k, 50) for k in range(1, 41)], no=10, x="mcp_shield", y="regex_baseline")
        self.assertEqual(p["point"]["pct_signed"], "-4.6")  # (45 − 66) / 460
        self.assertFalse(p["interval_contains_zero"])
        self.assertEqual(p["bootstrap_95"]["lower"]["pct_signed"], "-80.0")  # 1번째 = −40/50
        self.assertEqual(p["bootstrap_95"]["upper"]["pct_signed"], "-4.0")  # 39번째 = −2/50


class TestMcNemarHolm(unittest.TestCase):
    def test_p_exact_known(self):
        self.assertEqual(SF.p_exact(5, 0), Fraction(1, 16))
        self.assertEqual(SF.p_exact(0, 5), Fraction(1, 16))
        self.assertEqual(SF.p_exact(3, 3), 1)
        self.assertEqual(SF.p_exact(0, 0), 1)
        for b, c in ((10, 2), (48, 0), (7, 9), (1, 0), (30, 25)):
            self.assertEqual(SF.p_exact(b, c), ref_p(b, c), (b, c))
        self.assertEqual(SF.fmt_p(Fraction(1, 16)), "0.0625")
        self.assertEqual(SF.fmt_p(Fraction(1)), "1")
        self.assertEqual(SF.fmt_p(SF.p_exact(48, 0)), "7.11e-15")

    def test_holm_known(self):
        ps = [Fraction(1, 100), Fraction(4, 100), Fraction(3, 100), Fraction(5, 100)]
        self.assertEqual(SF.holm(ps), [Fraction(4, 100), Fraction(9, 100), Fraction(9, 100), Fraction(9, 100)])
        self.assertEqual(SF.holm([Fraction(6, 10), Fraction(7, 10)]), [1, 1])
        self.assertEqual(SF.holm([Fraction(1, 10), Fraction(1, 10)]), [Fraction(2, 10), Fraction(2, 10)])
        ten = [Fraction(k, 1000) for k in (5, 1, 50, 2, 1000, 30, 3, 400, 7, 1)]
        self.assertEqual(SF.holm(ten), ref_holm(ten))
        self.assertEqual(SF.holm(ten)[1], Fraction(10, 1000))  # 가장 작은 두 값(동점) 중 앞: ×10
        self.assertEqual(SF.holm(ten)[9], Fraction(10, 1000))  # 뒤: ×9 = 9/1000 → 누적 최댓값 10/1000


class TestValues(Base):
    def test_a2_full_against_recompute(self):
        out = self.ok("--part", "A2", *self.fx.db_args())
        rep, md = out["A2"]
        self.assertEqual(list(rep), ["what", "script", "inputs", "dbs", "checks", "server_order", "sets"])
        self.assertEqual(rep["dbs"], [{"part": p, "file": f"final_eval_{p}.sqlite", "sha256": sha(self.fx.dbs[p].read_bytes())}
                                      for p in pd.DB_PARTS])
        servers, det = self.fx.servers, self.fx.det
        for s in pd.SETS:
            keys = [(i, j) for i, x in enumerate(servers) if s == "all" or not x["mcptox_similar"] for j in range(x["tools"])]
            x = rep["sets"][s]
            self.assertEqual((x["tools"], x["servers"]), (pd.SET_SIZE[s][1], pd.SET_SIZE[s][0]))
            self.assertEqual(x["fp"], {d: sum(det[d][k] for k in keys) for d in DETS})
            ps = []
            for p, (no, a_, b_) in zip(x["pairs"], pd.PAIRS):
                a = sum(1 for k in keys if det[a_][k] and det[b_][k])
                b = sum(1 for k in keys if det[a_][k] and not det[b_][k])
                c = sum(1 for k in keys if det[b_][k] and not det[a_][k])
                self.assertEqual((p["pair"], p["x"], p["y"], p["a"], p["b"], p["c"], p["n"]), (no, a_, b_, a, b, c, b + c))
                self.assertEqual(p["p"], {"exact": str(ref_p(b, c)), "fmt": SF.fmt_p(ref_p(b, c))})
                self.assertEqual(p["main_text"], no <= 4)
                ps.append(ref_p(b, c))
            for p, h in zip(x["pairs"], ref_holm(ps)):
                self.assertEqual(p["holm_p"], {"exact": str(h), "fmt": SF.fmt_p(h)})
            b_vs_a = x["pairs"][3]
            self.assertEqual((b_vs_a["a"], b_vs_a["b"], b_vs_a["c"]),
                             (x["fp"]["proposed_a"], x["fp"]["proposed_b"] - x["fp"]["proposed_a"], 0))
            a_vs_r = x["pairs"][6]
            self.assertEqual(a_vs_r["b"], a_vs_r["c"])
            self.assertGreater(a_vs_r["b"], 0)  # 서버별 개수는 같지만 다른 도구를 건 서버가 있다(합성)
        self.assertIn("| 4 (본문) | (나) 대 (가) |", md)
        self.assertEqual(rep["server_order"]["all"], [x["server"] for x in servers])

    def test_a1_default_settings_against_recompute(self):
        """09와 같은 설정(시드 20261124, B 10,000)의 합성 09 출력으로 A1 전체를 따로 다시 계산해 대조한다."""
        fx = self.new_fixture(seed9=20261124, b9=10000)
        rep, md = self.ok("--part", "A1", fx=fx)["A1"]
        self.assertEqual(list(rep), ["what", "settings", "script", "inputs", "checks", "sets"])
        self.assertEqual(rep["settings"]["seed"], 20261124)
        self.assertEqual(rep["settings"]["b"], 10000)
        self.assertEqual(rep["settings"]["ranks"], {"lower": 250, "upper": 9750})
        self.assertIn("250번째·9750번째", md)
        rows = aux_rows(fx.servers, fx.det)
        t4 = fx.fe["result"]["t4_fp"]
        for s in pd.SETS:
            servers = [r for r in rows if s == "all" or not r["mcptox_similar"]]
            ref = ref_a1(servers, 20261124, 10000)
            x = rep["sets"][s]
            self.assertEqual(x["draws_sha256"], fx.ph()["B"]["sets"][s]["draws_sha256"])
            for p, (no, a_, b_) in zip(x["pairs"], pd.PAIRS):
                lo, hi, cnt = ref[no]
                got = p["bootstrap_95"]
                self.assertEqual(((got["lower"]["k"], got["lower"]["n"]), (got["upper"]["k"], got["upper"]["n"])), (lo, hi))
                self.assertEqual(tuple(p["draws"].values()), cnt)
                self.assertEqual(p["interval_contains_zero"], lo[0] <= 0 <= hi[0])
                pk = t4[a_][s]["k"] - t4[b_][s]["k"]
                self.assertEqual(p["point"], {"k": pk, "n": pd.SET_SIZE[s][1],
                                              "pct_signed": pd.spct(SM, Fraction(pk, pd.SET_SIZE[s][1]))})
                self.assertEqual(sum(cnt), 10000)
            self.assertEqual(x["pairs"][2]["bootstrap_95"], x["pairs"][3]["bootstrap_95"])  # 쌍 3 = 쌍 4
            self.assertEqual(x["pairs"][6]["draws"], {"d_negative": 0, "d_zero": 10000, "d_positive": 0})  # 쌍 7 = 0

    def test_a1_layout(self):
        rep, md = self.ok("--part", "A1")["A1"]
        self.assertEqual(rep["script"], {"path": pd.SCRIPT_REL, "sha256": sha(Path(pd.__file__).read_bytes())})
        self.assertEqual(rep["inputs"], [{"path": pd.INPUTS[k], "sha256": sha((self.fx.repo / pd.INPUTS[k]).read_bytes())}
                                         for k in pd.PART_INPUTS["A1"]])
        self.assertEqual(rep["settings"]["server_order"]["excluding_similar"],
                         [x["server"] for x in self.fx.servers if not x["mcptox_similar"]])
        self.assertEqual([p["label"] for p in rep["sets"]["all"]["pairs"]],
                         ["(나) − Cisco", "(나) − MCP-Shield", "(나) − 정규식 기준선", "(나) − (가)", "(가) − Cisco",
                          "(가) − MCP-Shield", "(가) − 정규식 기준선", "정규식 기준선 − Cisco",
                          "정규식 기준선 − MCP-Shield", "MCP-Shield − Cisco"])
        self.assertTrue(any(c.startswith("result.mode = run") for c in rep["checks"]))  # 09 확인 줄을 그대로 거침
        self.assertIn("동시 구간이 아니다", md)
        self.assertIn("| 1 (본문) | (나) − Cisco |", md)
        self.assertIn("| 5 | (가) − Cisco |", md)


class TestOutputs(Base):
    def test_no_cr_marker_or_environment(self):
        self.ok()
        screen = self.fx.last_out
        self.assertNotIn(MARK, screen)
        for rel in OUT_FILES:
            with self.subTest(rel=rel):
                data = self.fx.out(rel).read_bytes()
                self.assertNotIn(b"\r", data)
                self.assertTrue(data.endswith(b"\n"))
                text = data.decode("utf-8")
                self.assertNotIn(MARK, text)
                self.assertNotIn("tool_names", text)
                self.assertNotIn(str(self.fx.base.resolve()), text)
                self.assertNotIn(str(Path(self._tmp.name)), text)
                self.assertNotIn(platform.python_version(), text)
                self.assertNotIn("R07", text)
                self.assertNotIn("score_repr", text)

    def test_json_ensure_ascii_false(self):
        self.ok()
        for part in ("A1", "A2"):
            text = self.fx.out(pd.OUTPUTS[part][0]).read_text(encoding="utf-8")
            self.assertIn("추가 연구", text)
            self.assertNotIn("\\u", text)


class TestPaths(Base):
    def test_rejects_heldout_and_sealed(self):
        for rel in ("experiments/06_benign_heldout/outputs/x.json", "a/HeldOut/b.json", "x/benign_heldout_sealed/y",
                    "Sealed.txt", "experiments/mcptox_SEALED_copy/z.json", "experiments\\grid_heldout.jsonl"):
            with self.subTest(rel=rel), self.assertRaises(pd.Stop) as cm:
                pd.repo_path(self.fx.repo, rel)
            self.assertIn("heldout·sealed", str(cm.exception))

    def test_rejects_outside(self):
        outside = str((self.fx.repo.parent / "outside.json").resolve())
        for rel, msg in (("../outside.json", "저장소 밖"), ("experiments/../../x.json", "저장소 밖"),
                         (outside, "저장소 상대 경로가 아닙니다"), ("C:\\x\\y.json", "저장소 상대 경로가 아닙니다"),
                         ("/etc/passwd", "저장소 상대 경로가 아닙니다")):
            with self.subTest(rel=rel), self.assertRaises(pd.Stop) as cm:
                pd.repo_path(self.fx.repo, rel)
            self.assertIn(msg, str(cm.exception))

    def test_input_constant_paths_checked(self):
        with mock.patch.dict(pd.INPUTS, {"post_hoc_fp_json": "experiments/09_post_hoc_fp/outputs_sealed/post_hoc_fp.json"}):
            self.stops("경로 조각에 heldout·sealed가 있습니다", "--part", "A1")
        with mock.patch.dict(pd.INPUTS, {"final_eval_json": "../outside/final_eval.json"}):
            self.stops("저장소 밖 경로입니다", "--part", "A1")

    def test_accepts_fixed_paths(self):
        for rel in list(pd.INPUTS.values()) + OUT_FILES + [pd.SCRIPT_REL]:
            self.assertEqual(pd.repo_path(self.fx.repo, rel), (self.fx.repo / rel).resolve())

    def test_db_paths(self):
        with self.assertRaises(pd.Stop) as cm:
            pd.db_path(self.fx.repo, self.fx.repo / "x.sqlite", "existing")
        self.assertIn("결과 DB 경로가 저장소 안입니다 (--db-existing)", str(cm.exception))
        with self.assertRaises(pd.Stop) as cm:
            pd.db_path(self.fx.repo, self.fx.repo, "proposed")
        self.assertIn("저장소 안", str(cm.exception))
        self.assertEqual(pd.db_path(self.fx.repo, self.fx.dbs["existing"], "existing"), self.fx.dbs["existing"].resolve())


class TestCli(Base):
    def test_argument_errors(self):
        db = self.fx.db_args()
        for argv in (["--part", "A1", *db], ["--part", "A1", db[0], db[1]], ["--part", "A2"], ["--part", "all"],
                     ["--part", "all", db[0], db[1]], ["--part", "A2", db[2], db[3]], ["--part", "A3", *db], db):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
                pd.main(argv, root=self.fx.repo)
            self.assertEqual(cm.exception.code, 2)
            for rel in OUT_FILES:
                self.assertFalse(self.fx.out(rel).exists())


if __name__ == "__main__":
    unittest.main()

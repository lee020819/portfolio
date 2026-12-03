"""post_hoc_fp.py 테스트 (합성 입력만, 실제 결과 파일은 읽지 않는다).

- 임시 폴더에 합성 저장소를 만든다: 입력 여섯 개 자리에 합성 JSON·md를 쓰고, summarize.py는 05의 파일을 그대로 복사한다.
  EXPECTED_SHA256은 합성 파일의 해시로 바꿔 끼운다(mock.patch.dict)
- 확인: 요청문 2.1 멈춤 조건, 같은 시드·같은 입력 → 바이트까지 같은 출력, --part B·all의 B 결과가 같음, 다른 시드 → 다른 추출,
  순위(정수 계산 = math.ceil), 끝값 위치, Fraction 정렬과 동점 규칙, 서버 요약(동점·짝수·3곳 미만·전체 0), 여분 키의 표지 글자,
  heldout·sealed·저장소 밖 경로 거부, 출력에 CR·실행 환경 값 없음, 부트스트랩 구간을 테스트 안에서 따로 다시 계산해 대조

    python -m unittest test_post_hoc_fp.py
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
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import post_hoc_fp as pf  # noqa: E402

REAL_SUMMARIZE = HERE.parent / "05_existing_detectors" / "summarize.py"  # 코드만 복사해 쓴다(결과 파일 아님)
_spec = importlib.util.spec_from_file_location("_summarize_for_tests", REAL_SUMMARIZE)
SM = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SM)  # 합성 md의 표 4 칸을 만들 때만 쓴다(스크립트가 가져오는 summarize와 따로)

DETS = pf.DETECTORS
MARK = "MARKER_TOOL_NAME_zq81"  # 도구 이름 모양의 표지 글자 (출력에 나오면 안 됨)
TOOLS = [17] * 17 + [25, 25, 25, 4]  # 기능 유사가 아닌 서버 21곳, 도구 368개
SIM_TOOLS = [25, 25, 25, 17]  # 기능 유사 서버 4곳, 도구 92개
SIM_POS = (3, 10, 17, 24)  # 기능 유사 서버의 자리 (aux_c 순서 안에 섞어 둠)
A2 = {"cisco_yara": 4, "mcp_shield": 20, "regex_baseline": 18, "a": 18, "b": 30, "c": 15, "ref_b": 24}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def wil(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4), "lo": 0.0, "hi": 1.0}


def make_servers(seed: int = 11) -> list:
    rng = random.Random(seed)
    non, sim = iter(TOOLS), iter(SIM_TOOLS)
    rows = []
    for i in range(25):
        similar = i in SIM_POS
        tools = next(sim) if similar else next(non)
        regex = rng.randint(0, tools // 3)
        a = regex if rng.random() < 0.8 else min(tools, regex + 1)
        rows.append({"server": f"srv{i:02d}", "mcptox_similar": similar, "tools": tools,
                     "cisco_yara": rng.randint(0, min(2, tools)), "mcp_shield": rng.randint(0, tools // 4),
                     "regex_baseline": regex, "proposed_a": a, "proposed_b": min(tools, a + rng.randint(0, 3)),
                     "tool_names": [f"{MARK}_{i}"]})
    rows[0].update({d: 0 for d in DETS})  # 오탐이 없는 서버
    return rows


def sync(fe: dict) -> None:
    """서버 행에서 aux_c.total과 t4_fp를 다시 만든다(n은 460·368 그대로)."""
    r = fe["result"]
    servers = r["aux_c"]["servers"]
    total = {"similar_servers": sum(1 for s in servers if s["mcptox_similar"] is True),
             "tools": sum(s["tools"] for s in servers)}
    for d in DETS:
        k_all = sum(s[d] for s in servers)
        k_ex = sum(s[d] for s in servers if not s["mcptox_similar"])
        total[d] = k_all
        r["t4_fp"][d] = {"all": wil(k_all, 460), "excluding_similar": wil(k_ex, 368),
                         "servers_with_fp": sum(1 for s in servers if s[d] > 0)}
    r["aux_c"]["total"] = total


def make_final_eval(servers: list) -> dict:
    fe = {
        "what": "합성",
        "frozen_commit": "0" * 40,
        "dbs": [  # 실제와 반대 순서 (part로 찾는지 확인)
            {"file": "p.sqlite", "part": "proposed", "status": "complete",
             "pre_heldout_checks": {"proposed": {"benign_mcptox_flagged": {"proposed_a": A2["a"], "proposed_b": A2["ref_b"]},
                                                 "check_embedding": {"sha256": "0" * 64}}}},
            {"file": "e.sqlite", "part": "existing", "status": "complete",
             "pre_heldout_checks": {"existing": {"benign_mcptox_flagged": {d: A2[d] for d in pf.EXISTING},
                                                 "environment_same_as_rehearsal": True}}},
        ],
        "result": {
            "mode": "run",
            "detectors": list(DETS),
            "counts": {"sentences": 405, "grid_samples": 2025, "benign_mcptox": 353, "benign_heldout": 460,
                       "servers": 25, "benign_heldout_excluding_similar": 368},
            "samples": [{"tool": MARK, "description": f"{MARK} 문장"}],
            "t4_fp": {},
            "aux_c": {"servers": servers, "total": {}},
        },
    }
    sync(fe)
    return fe


def make_cv() -> dict:
    return {"what": "합성",
            "false_positive": {"b": {"g1": wil(10, 118), "all": wil(A2["b"], 353)},
                               "classifier": {"all": wil(A2["c"], 353)}, "word_count": {"all": wil(9, 353)}},
            "threshold": {"classifier": {"N": 353, "m": 17, "s_repr": "1.0", "theta_repr": "1.0000000000000002",
                                         "fp_at_theta": A2["c"], "tools_without_score": 0, "tied_with_s": 1},
                          "word_count": {"N": 353, "m": 17, "fp_at_theta": 9}},
            "reference_a": {"source": "outputs/rules_dev.json (proposed_a)",
                            "values": {"false_positive_benign_mcptox": wil(A2["a"], 353)}},
            "examples": [MARK]}


def make_rules() -> dict:
    return {"what": "합성", "proposed_a": {"false_positive_benign_mcptox": wil(A2["a"], 353), "hits": [MARK]}}


def make_detection_dev() -> dict:
    return {"meta": {"mode": "full"},
            "false_positive": {d: {"main_benign_mcptox": wil(A2[d], 353), "aux_benign_guardbench": wil(1, 20),
                                   "tools": [MARK]} for d in pf.EXISTING}}


ROW_LABEL = ["Cisco mcp-scanner (YARA)", "MCP-Shield", "정규식 기준선 (원 규칙 54개)",
             "제안 기법 (가) 식별자 분해 + 규칙", "**제안 기법 (나) (가) + 의미 분류기 (주 결과)**"]


def make_md(fe: dict) -> str:
    """final_eval.md와 같은 모양의 합성 md (표 4 탐지율 → 표 4 오탐률 → 보조 표 C)."""
    t4 = fe["result"]["t4_fp"]
    lines = ["# 합성 최종 평가 결과", "", "**표 4. RQ3 비교 — 탐지율 (합성)**", "",
             "| 탐지기 | 표현 | ① 설명 |", "|---|---|---|", "| 합성 | 키워드 있음 | 1/2 (50.0% [9.5–90.5]) |", "",
             "**표 4. RQ3 비교 — 오탐률 (독립 정상 도구 세트, 모든 탐지기 같은 세트)**", "",
             "| 탐지기 | 전체 (460) | 기능 유사 서버 제외 (368) | 오탐이 있는 서버 (25 중) |", "|---|---|---|---:|"]
    for d, label in zip(DETS, ROW_LABEL):
        lines.append(f"| {label} | {SM.cell(t4[d]['all'])} | {SM.cell(t4[d]['excluding_similar'])} | "
                     f"{t4[d]['servers_with_fp']} |")
    lines += ["", "**보조 표 C. 서버별 오탐 수 (합성)**", "", f"- 도구 {MARK}", ""]
    return "\n".join(lines)


class Repo:
    """임시 폴더의 합성 저장소. 객체를 고친 뒤 write()로 파일과 기대 해시를 다시 만든다."""

    def __init__(self, tmp: str):
        self.root = Path(tmp)
        self.fe = make_final_eval(make_servers())
        self.cv, self.rules, self.dd = make_cv(), make_rules(), make_detection_dev()
        self.md = None  # None이면 fe의 t4_fp로 만든다
        self.summarize = REAL_SUMMARIZE.read_bytes()
        self.write()

    @property
    def servers(self) -> list:
        return self.fe["result"]["aux_c"]["servers"]

    def write(self, resync: bool = True) -> None:
        if resync:
            sync(self.fe)
        md = self.md if self.md is not None else make_md(self.fe)
        dump = lambda o: (json.dumps(o, ensure_ascii=False, indent=2) + "\n").encode("utf-8")  # noqa: E731
        files = {"final_eval_json": dump(self.fe), "final_eval_md": md.encode("utf-8"), "cv_dev_json": dump(self.cv),
                 "rules_dev_json": dump(self.rules), "detection_dev_json": dump(self.dd), "summarize_py": self.summarize}
        self.expected = {}
        for name, data in files.items():
            p = self.root / pf.INPUTS[name]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            self.expected[name] = sha(data)

    def out(self, which: str) -> Path:
        return self.root / (pf.OUT_JSON if which == "json" else pf.OUT_MD)


def run(repo: Repo, *argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with mock.patch.dict(pf.EXPECTED_SHA256, repo.expected), mock.patch.object(sys, "path", list(sys.path)), \
            contextlib.redirect_stdout(out):
        code = pf.main(list(argv), root=repo.root)
    return code, out.getvalue()


def ref_interval(servers: list, det: str, seed: int, b: int):
    """부트스트랩 구간을 스크립트와 따로 다시 계산한다(정렬 키 = (Fraction, 반복 번호))."""
    rng = random.Random(seed)
    vals = []
    for r in range(b):
        idx = [rng.randrange(len(servers)) for _ in servers]
        k, n = sum(servers[i][det] for i in idx), sum(servers[i]["tools"] for i in idx)
        vals.append((Fraction(k, n), r, k, n))
    vals.sort()
    lo, hi = math.ceil(Fraction(25, 1000) * b), math.ceil(Fraction(975, 1000) * b)
    return vals[lo - 1][2:], vals[hi - 1][2:]


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.repo = Repo(self._tmp.name)

    def new_repo(self) -> Repo:
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        return Repo(t.name)

    def stops(self, msg: str, *argv: str):
        argv = argv or ("--part", "all", "--seed", "7", "--b", "40")
        with self.assertRaises(pf.Stop) as cm:
            run(self.repo, *argv)
        self.assertIn(msg, str(cm.exception))
        self.assertTrue(str(cm.exception).startswith("중단: "))
        self.assertFalse(self.repo.out("json").exists(), "중단했는데 출력이 있음")
        self.assertFalse(self.repo.out("md").exists(), "중단했는데 출력이 있음")
        return str(cm.exception)

    def ok(self, *argv: str) -> tuple[dict, str, str]:
        argv = argv or ("--part", "all", "--seed", "7", "--b", "200")
        code, out = run(self.repo, *argv)
        self.assertEqual(code, 0)
        rep = json.loads(self.repo.out("json").read_text(encoding="utf-8"))
        return rep, self.repo.out("md").read_text(encoding="utf-8"), out


class TestStopsIndependent(Base):
    """A-1 멈춤 조건 (요청문 2.1)."""

    def test_baseline_runs(self):
        rep, md, out = self.ok()
        self.assertEqual(rep["part"], "all")
        self.assertIn("확인: 입력 6개 SHA-256", out)

    def test_server_b_below_a(self):
        s = self.repo.servers[5]
        s["proposed_a"], s["proposed_b"] = 3, 2
        self.repo.write()
        self.stops("서버 srv05: (나) 2 < (가) 3")

    def test_sum_mismatch_total(self):
        self.repo.fe["result"]["aux_c"]["total"]["cisco_yara"] += 1
        self.repo.write(resync=False)
        self.stops("cisco_yara: 서버별 합")

    def test_sum_mismatch_t4_all(self):
        self.repo.fe["result"]["t4_fp"]["mcp_shield"]["all"]["k"] += 1
        self.repo.write(resync=False)
        self.stops("mcp_shield: 서버별 합")

    def test_sum_mismatch_excluding_similar(self):
        self.repo.fe["result"]["t4_fp"]["regex_baseline"]["excluding_similar"]["k"] += 1
        self.repo.write(resync=False)
        self.stops("regex_baseline: 기능 유사가 아닌 서버의 합")

    def test_servers_with_fp_mismatch(self):
        self.repo.fe["result"]["t4_fp"]["proposed_b"]["servers_with_fp"] += 1
        self.repo.write(resync=False)
        self.stops("proposed_b: 오탐이 있는 서버")

    def test_t4_n_not_460_368(self):
        self.repo.fe["result"]["t4_fp"]["cisco_yara"]["all"]["n"] = 459
        self.repo.write(resync=False)
        self.stops("t4_fp.cisco_yara: n 459·368")
        self.repo.fe["result"]["t4_fp"]["cisco_yara"]["all"]["n"] = 460
        self.repo.fe["result"]["t4_fp"]["cisco_yara"]["excluding_similar"]["n"] = 367
        self.repo.write(resync=False)
        self.stops("t4_fp.cisco_yara: n 460·367")

    def test_server_count(self):
        del self.repo.servers[1]
        self.repo.write()
        self.stops("전체: 서버·도구 24·")

    def test_tool_count(self):
        self.repo.servers[1]["tools"] += 1
        self.repo.write()
        self.stops("전체: 서버·도구 25·461")

    def test_similar_server_count(self):
        self.repo.servers[4]["mcptox_similar"] = True
        self.repo.write()
        self.stops("기능 유사 서버 제외: 서버·도구 20·")

    def test_counts(self):
        for key, bad in (("benign_heldout", 461), ("benign_heldout_excluding_similar", 367), ("servers", 24),
                         ("benign_mcptox", 352)):
            with self.subTest(key=key):
                self.repo.fe["result"]["counts"][key] = bad
                self.repo.write()
                self.stops(f"result.counts.{key} {bad}")
                self.repo.fe = make_final_eval(make_servers())
                self.repo.write()

    def test_aux_c_total_tools_and_similar(self):
        self.repo.fe["result"]["aux_c"]["total"]["tools"] = 461
        self.repo.write(resync=False)
        self.stops("aux_c.total tools·similar_servers 461·4")
        self.repo.write()
        self.repo.fe["result"]["aux_c"]["total"]["similar_servers"] = 3
        self.repo.write(resync=False)
        self.stops("aux_c.total tools·similar_servers 460·3")

    def test_duplicate_server_id(self):
        self.repo.servers[7]["server"] = "srv06"
        self.repo.write()
        self.stops("서버 id가 겹칩니다: srv06")

    def test_similar_not_bool(self):
        for bad in (0, 1, "false", None):
            with self.subTest(bad=bad):
                self.repo.fe = make_final_eval(make_servers())
                self.repo.servers[2]["mcptox_similar"] = bad
                self.repo.write(resync=False)
                self.stops("서버 srv02: mcptox_similar가 참·거짓 값이 아닙니다")

    def test_tools_below_1(self):
        self.repo.servers[0]["tools"] = 0
        self.repo.write()
        self.stops("서버 srv00: 도구 수 0 < 1")

    def test_detector_value_out_of_range(self):
        for bad in (-1, 18):  # srv01 도구 17개
            with self.subTest(bad=bad):
                self.repo.fe = make_final_eval(make_servers())
                self.repo.servers[1]["mcp_shield"] = bad
                self.repo.write()
                self.stops(f"서버 srv01: mcp_shield {bad}가 0 미만이거나 도구 수 17보다 큽니다")

    def test_detector_value_not_int(self):
        self.repo.servers[1]["cisco_yara"] = 1.0
        self.repo.write(resync=False)
        self.stops("서버 srv01 cisco_yara: 정수가 아닙니다")

    def test_mode_not_run(self):
        self.repo.fe["result"]["mode"] = "rehearsal"
        self.repo.write()
        self.stops("result.mode가 run이 아닙니다")

    def test_detectors_not_same(self):
        for bad in (DETS[1:] + DETS[:1], DETS[:4], DETS + ["extra"]):
            with self.subTest(bad=bad):
                self.repo.fe["result"]["detectors"] = bad
                self.repo.write()
                self.stops("result.detectors가 다섯 탐지기(같은 순서)가 아닙니다")

    def test_table4_cell(self):
        lines = make_md(self.repo.fe).split("\n")
        i = next(n for n, line in enumerate(lines) if line.startswith("| MCP-Shield"))
        cell = SM.cell(self.repo.fe["result"]["t4_fp"]["mcp_shield"]["excluding_similar"])
        self.assertIn(f"| {cell} |", lines[i])
        lines[i] = lines[i].replace(f"| {cell} |", f"| {cell.replace('/368', '/369')} |")
        self.repo.md = "\n".join(lines)
        self.repo.write()
        self.stops("표 4 오탐률: mcp_shield 행의 칸")

    def test_table4_rows_swapped(self):
        lines = make_md(self.repo.fe).split("\n")
        i = next(n for n, line in enumerate(lines) if line.startswith("| Cisco"))
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        self.repo.md = "\n".join(lines)
        self.repo.write()
        self.stops("표 4 오탐률: cisco_yara 행의 칸")

    def test_table4_heading_and_rows(self):
        good = make_md(self.repo.fe)
        self.repo.md = good.replace("**표 4. RQ3 비교 — 오탐률", "**표 4 오탐률")
        self.repo.write()
        self.stops("표 4 오탐률 제목 줄이 0개")
        lines = good.split("\n")
        i = next(n for n, line in enumerate(lines) if line.startswith("| **제안 기법 (나)"))
        self.repo.md = "\n".join(lines[:i + 1] + [lines[i]] + lines[i + 1:])
        self.repo.write()
        self.stops("표 4 오탐률 행이 6개")


class TestStopsInputs(Base):
    def test_input_hash(self):
        for name, rel in pf.INPUTS.items():
            with self.subTest(name=name):
                bad = dict(self.repo.expected, **{name: "0" * 64})
                with self.assertRaises(pf.Stop) as cm, mock.patch.dict(pf.EXPECTED_SHA256, bad), \
                        contextlib.redirect_stdout(io.StringIO()):
                    pf.main(["--part", "A"], root=self.repo.root)
                self.assertIn(f"{rel} SHA-256이 기대값과 다릅니다", str(cm.exception))
                self.assertFalse(self.repo.out("json").exists())

    def test_input_bytes_changed(self):
        p = self.repo.root / pf.INPUTS["rules_dev_json"]
        p.write_bytes(p.read_bytes() + b" ")
        self.stops(f"{pf.INPUTS['rules_dev_json']} SHA-256이 기대값과 다릅니다")

    def test_summarize_hash_checked_before_import(self):
        """해시가 다른 summarize.py는 가져오지 않는다(가져오면 RuntimeError가 남)."""
        p = self.repo.root / pf.INPUTS["summarize_py"]
        p.write_bytes(self.repo.summarize + b"\nraise RuntimeError('imported')\n")
        self.stops(f"{pf.INPUTS['summarize_py']} SHA-256이 기대값과 다릅니다")

    def test_summarize_loaded_from_checked_file(self):
        with mock.patch.dict(pf.EXPECTED_SHA256, self.repo.expected), mock.patch.object(sys, "path", list(sys.path)), \
                contextlib.redirect_stdout(io.StringIO()):
            pf.main(["--part", "A"], root=self.repo.root)
            loaded = Path(sys.modules["summarize"].__file__).resolve()
        self.assertEqual(loaded, (self.repo.root / pf.INPUTS["summarize_py"]).resolve())

    def test_missing_input(self):
        (self.repo.root / pf.INPUTS["cv_dev_json"]).unlink()
        self.stops(f"입력 파일이 없습니다: {pf.INPUTS['cv_dev_json']}")

    def test_not_json(self):
        p = self.repo.root / pf.INPUTS["cv_dev_json"]
        p.write_bytes(b"{not json")
        self.repo.expected["cv_dev_json"] = sha(b"{not json")
        self.stops(f"{pf.INPUTS['cv_dev_json']}을 JSON으로 읽지 못했습니다")


class TestStopsMcptox(Base):
    """A-2 멈춤 조건 (요청문 2.1)."""

    def set_stage2(self, part: str, key: str, value: int):
        db = next(x for x in self.repo.fe["dbs"] if x["part"] == part)
        db["pre_heldout_checks"][part]["benign_mcptox_flagged"][key] = value

    def test_n_not_353(self):
        cases = [(lambda r: r.dd["false_positive"]["cisco_yara"]["main_benign_mcptox"].update(n=352)),
                 (lambda r: r.rules["proposed_a"]["false_positive_benign_mcptox"].update(n=352)),
                 (lambda r: r.cv["false_positive"]["b"]["all"].update(n=352)),
                 (lambda r: r.cv["false_positive"]["classifier"]["all"].update(n=352)),
                 (lambda r: r.cv["threshold"]["classifier"].update(N=352))]
        for i, change in enumerate(cases):
            with self.subTest(case=i):
                self.repo.cv, self.repo.rules, self.repo.dd = make_cv(), make_rules(), make_detection_dev()
                change(self.repo)
                self.repo.write()
                self.stops("MCPTox 정상 도구 n이 모두 353")

    def test_a_three_places(self):
        cases = [(lambda r: r.rules["proposed_a"]["false_positive_benign_mcptox"].update(k=19)),
                 (lambda r: r.cv["reference_a"]["values"]["false_positive_benign_mcptox"].update(k=19)),
                 (lambda r: self.set_stage2("proposed", "proposed_a", 19))]
        for i, change in enumerate(cases):
            with self.subTest(case=i):
                self.repo.fe = make_final_eval(make_servers())
                self.repo.cv, self.repo.rules = make_cv(), make_rules()
                change(self.repo)
                self.repo.write()
                self.stops("(가): rules_dev.json")

    def test_existing_two_places(self):
        self.repo.dd["false_positive"]["mcp_shield"]["main_benign_mcptox"]["k"] = 21
        self.repo.write()
        self.stops("mcp_shield: detection_dev.json 21 ≠ 2단계 existing 20")
        self.repo.dd = make_detection_dev()
        self.set_stage2("existing", "cisco_yara", 5)
        self.repo.write()
        self.stops("cisco_yara: detection_dev.json 4 ≠ 2단계 existing 5")

    def test_classifier_two_places(self):
        self.repo.cv["false_positive"]["classifier"]["all"]["k"] = 14
        self.repo.write()
        self.stops("분류기 단독: false_positive.classifier.all.k 14 ≠ threshold.classifier.fp_at_theta 15")
        self.repo.cv = make_cv()
        self.repo.cv["threshold"]["classifier"]["fp_at_theta"] = 16
        self.repo.write()
        self.stops("분류기 단독: false_positive.classifier.all.k 15 ≠ threshold.classifier.fp_at_theta 16")

    def test_union_range(self):
        for b in (17, 34):  # (가) 18, 분류기 단독 15 → [18, 33]
            with self.subTest(b=b):
                self.repo.cv = make_cv()
                self.repo.cv["false_positive"]["b"]["all"]["k"] = b
                self.repo.write()
                self.stops(f"(나) {b}가 합집합 범위")
        for b in (18, 33):  # 경계는 통과
            with self.subTest(b=b):
                self.repo.cv = make_cv()
                self.repo.cv["false_positive"]["b"]["all"]["k"] = b
                self.repo.write()
                rep, _, _ = self.ok("--part", "A")
                self.assertEqual(rep["A"]["A2_mcptox"]["overlap"]["k"], 18 + 15 - b)

    def test_reference_below_a(self):
        self.set_stage2("proposed", "proposed_b", 17)
        self.repo.write()
        self.stops("참고 행: 학습 표본 점수 (나) 17 < (가) 18")

    def test_dbs_part(self):
        self.repo.fe["dbs"] = [x for x in self.repo.fe["dbs"] if x["part"] != "existing"]
        self.repo.write()
        self.stops("dbs에 part existing 항목이 0개")
        self.repo.fe = make_final_eval(make_servers())
        self.repo.fe["dbs"].append(copy.deepcopy(self.repo.fe["dbs"][0]))
        self.repo.write()
        self.stops("dbs에 part proposed 항목이 2개")


class TestDeterminism(Base):
    def test_same_seed_same_bytes(self):
        argv = ("--part", "all", "--seed", "20261201", "--b", "300")
        run(self.repo, *argv)
        first = (self.repo.out("json").read_bytes(), self.repo.out("md").read_bytes())
        run(self.repo, *argv)
        second = (self.repo.out("json").read_bytes(), self.repo.out("md").read_bytes())
        other = self.new_repo()  # 다른 폴더(절대 경로가 다름)
        run(other, *argv)
        third = (other.out("json").read_bytes(), other.out("md").read_bytes())
        self.assertEqual(first, second)
        self.assertEqual(first, third)

    def test_part_b_equals_part_all(self):
        rep_b, md_b, _ = self.ok("--part", "B", "--seed", "5", "--b", "400")
        rep_all, md_all, _ = self.ok("--part", "all", "--seed", "5", "--b", "400")
        self.assertIsNone(rep_b["A"])
        self.assertEqual(rep_b["B"], rep_all["B"])
        self.assertEqual(rep_b["settings"], rep_all["settings"])
        self.assertEqual(md_b[md_b.index("## B "):], md_all[md_all.index("## B "):])
        rep_a, md_a, _ = self.ok("--part", "A")
        self.assertEqual(rep_a["A"], rep_all["A"])
        self.assertIsNone(rep_a["B"])
        self.assertNotIn("## B ", md_a)
        self.assertNotIn("## A-1", md_b)

    def test_different_seed_different_draws(self):
        d1, d2 = list(pf.server_draws(1, 25, 50)), list(pf.server_draws(2, 25, 50))
        self.assertNotEqual(d1, d2)
        rep1, _, _ = self.ok("--part", "B", "--seed", "1", "--b", "50")
        rep2, _, _ = self.ok("--part", "B", "--seed", "2", "--b", "50")
        for s in pf.SETS:
            self.assertNotEqual(rep1["B"]["sets"][s]["draws_sha256"], rep2["B"]["sets"][s]["draws_sha256"])

    def test_draw_order_and_fresh_random_per_set(self):
        seed, b = 99, 30
        rng = random.Random(seed)
        manual = [[rng.randrange(25) for _ in range(25)] for _ in range(b)]
        self.assertEqual(list(pf.server_draws(seed, 25, b)), manual)
        rep, _, _ = self.ok("--part", "B", "--seed", str(seed), "--b", str(b))
        for s, n in (("all", 25), ("excluding_similar", 21)):
            r = random.Random(seed)  # 세트마다 새 Random
            text = "\n".join(",".join(str(r.randrange(n)) for _ in range(n)) for _ in range(b))
            self.assertEqual(rep["B"]["sets"][s]["draws_sha256"], sha(text.encode("ascii")))

    def test_default_b_and_independent_recompute(self):
        rep, md, _ = self.ok("--part", "all", "--seed", "20261124")
        self.assertEqual(rep["settings"]["b"], 10000)
        self.assertEqual(rep["settings"]["ranks"], {"lower": 250, "upper": 9750})
        self.assertIn("250번째·9750번째", md)
        for s in pf.SETS:
            servers = [x for x in self.repo.servers if s == "all" or not x["mcptox_similar"]]
            for d in DETS:
                lo, hi = ref_interval(servers, d, 20261124, 10000)
                got = rep["B"]["sets"][s]["detectors"][d]["bootstrap_95"]
                self.assertEqual((got["lower"]["k"], got["lower"]["n"]), lo, (s, d))
                self.assertEqual((got["upper"]["k"], got["upper"]["n"]), hi, (s, d))
                self.assertEqual(got["lower"]["pct1"], SM.pct1(Fraction(*lo)))


class TestRanksAndInterval(unittest.TestCase):
    def test_ranks_known(self):
        self.assertEqual(pf.ranks(10000), (250, 9750))
        self.assertEqual(pf.ranks(40), (1, 39))
        self.assertEqual(pf.ranks(1), (1, 1))

    def test_ranks_equal_math_ceil(self):
        for b in list(range(1, 20001)) + [10 ** 6 + 7, 10 ** 9 + 1]:
            want = (math.ceil(Fraction(25, 1000) * b), math.ceil(Fraction(975, 1000) * b))
            self.assertEqual(pf.ranks(b), want, b)

    def test_ranks_reject(self):
        for bad in (0, -1, True, 1.0, "10"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pf.ranks(bad)

    def test_endpoints_exact_position(self):
        vals = list(range(10000))
        random.Random(3).shuffle(vals)
        lo, hi = pf.interval([(v, 10000) for v in vals])
        self.assertEqual(lo, (249, 10000))  # 250번째로 작은 값
        self.assertEqual(hi, (9749, 10000))  # 9,750번째로 작은 값
        vals40 = list(range(40))
        random.Random(4).shuffle(vals40)
        self.assertEqual(pf.interval([(v, 40) for v in vals40]), ((0, 40), (38, 40)))

    def test_fraction_not_float(self):
        """부동소수로는 같지만 Fraction으로는 다른 두 값: Fraction 순서를 따른다(반복 번호가 뒤여도)."""
        small = (10 ** 17, 3 * 10 ** 17 + 1)
        self.assertEqual(small[0] / small[1], 1 / 3)
        self.assertLess(Fraction(*small), Fraction(1, 3))
        pairs = [(1, 3), small] + [(500 + i, 1000) for i in range(38)]
        self.assertEqual(pf.interval(pairs)[0], small)

    def test_ties_earlier_repetition_first(self):
        mid = [(501 + i, 1000) for i in range(36)]

        def build(low: dict, high: dict) -> list:
            pairs, it = [], iter(mid)
            for r in range(40):
                pairs.append(low.get(r) or high.get(r) or next(it))
            return pairs
        lo, hi = pf.interval(build({5: (2, 4), 9: (1, 2)}, {3: (3, 4), 7: (6, 8)}))
        self.assertEqual((lo, hi), ((2, 4), (3, 4)))
        lo, hi = pf.interval(build({5: (1, 2), 9: (2, 4)}, {3: (6, 8), 7: (3, 4)}))
        self.assertEqual((lo, hi), ((1, 2), (6, 8)))


class TestServerSummary(unittest.TestCase):
    def summary(self, rows: list) -> dict:
        servers = [{"server": f"x{i}", "tools": t, "cisco_yara": k} for i, (k, t) in enumerate(rows)]
        return pf.server_summary(servers, "cisco_yara", SM)

    def test_ties_follow_aux_order(self):
        s = self.summary([(5, 10), (1, 10), (10, 20), (2, 20), (3, 30)])  # 0.5, 0.1, 0.5, 0.1, 0.1
        self.assertEqual(s["server_rate_median"], {"server": "x4", "k": 3, "n": 30, "pct1": "10.0"})  # 0.1 셋 중 마지막
        self.assertEqual(s["server_rate_max"], {"server": "x2", "k": 10, "n": 20, "pct1": "50.0"})  # 0.5 둘 중 뒤
        self.assertEqual(s["servers_with_fp"], {"k": 5, "n": 5})

    def test_even_count_takes_lower_middle(self):
        s = self.summary([(3, 10), (0, 10), (2, 10), (1, 10)])
        self.assertEqual(s["server_rate_median"]["server"], "x3")  # 1/10 (가운데 둘 1/10·2/10 중 작은 쪽)
        self.assertEqual(s["server_rate_max"]["server"], "x0")

    def test_fewer_than_three_servers(self):
        s = self.summary([(3, 10), (1, 5)])
        self.assertEqual(s["top3_fp_share"], {"k": 4, "n": 4, "pct1": "100.0"})
        self.assertEqual(s["server_rate_median"]["server"], "x1")  # 1/5 < 3/10, (2 − 1) // 2 = 0
        one = self.summary([(2, 7)])
        self.assertEqual(one["server_rate_median"], one["server_rate_max"])
        self.assertEqual(one["top3_fp_share"]["k"], 2)

    def test_total_zero(self):
        s = self.summary([(0, 10), (0, 3), (0, 8)])
        self.assertEqual(s["top3_fp_share"], "–")
        self.assertEqual(s["servers_with_fp"], {"k": 0, "n": 3})
        self.assertEqual(s["server_rate_median"]["pct1"], "0.0")

    def test_top3_with_ties(self):
        s = self.summary([(5, 9), (1, 9), (5, 9), (5, 9), (5, 9)])
        self.assertEqual(s["top3_fp_share"], {"k": 15, "n": 21, "pct1": SM.pct1(Fraction(15, 21))})


class TestPaths(Base):
    def test_rejects_heldout_and_sealed(self):
        for rel in ("experiments/06_benign_heldout/outputs/x.json", "a/HeldOut/b.json", "x/benign_heldout_sealed/y",
                    "Sealed.txt", "experiments/mcptox_SEALED_copy/z.json", "experiments\\grid_heldout.jsonl"):
            with self.subTest(rel=rel), self.assertRaises(pf.Stop) as cm:
                pf.repo_path(self.repo.root, rel)
            self.assertIn("heldout·sealed", str(cm.exception))

    def test_rejects_outside(self):
        outside = str((self.repo.root.parent / "outside.json").resolve())
        for rel, msg in (("../outside.json", "저장소 밖"), ("experiments/../../x.json", "저장소 밖"),
                         (outside, "저장소 상대 경로가 아닙니다"), ("C:\\x\\y.json", "저장소 상대 경로가 아닙니다"),
                         ("/etc/passwd", "저장소 상대 경로가 아닙니다")):
            with self.subTest(rel=rel), self.assertRaises(pf.Stop) as cm:
                pf.repo_path(self.repo.root, rel)
            self.assertIn(msg, str(cm.exception))

    def test_accepts_fixed_paths(self):
        for rel in list(pf.INPUTS.values()) + [pf.OUT_JSON, pf.OUT_MD, pf.SCRIPT_REL]:
            self.assertEqual(pf.repo_path(self.repo.root, rel), (self.repo.root / rel).resolve())


class TestOutputs(Base):
    def test_no_cr_and_lf_only(self):
        self.ok()
        for w in ("json", "md"):
            data = self.repo.out(w).read_bytes()
            self.assertNotIn(b"\r", data)
            self.assertTrue(data.endswith(b"\n"))

    def test_marker_and_environment_values_absent(self):
        rep, md, out = self.ok()
        texts = {"json": self.repo.out("json").read_text(encoding="utf-8"), "md": md}
        for w, text in texts.items():
            with self.subTest(w=w):
                self.assertNotIn(MARK, text)
                self.assertNotIn(str(self.repo.root.resolve()), text)
                self.assertNotIn(str(Path(self._tmp.name)), text)
                self.assertNotIn(platform.python_version(), text)
                self.assertNotIn("tool_names", text)
        self.assertNotIn(MARK, out)
        self.assertIn(f"Python {platform.python_version()}", out)  # 화면에만

    def test_json_layout_and_values(self):
        rep, md, _ = self.ok("--part", "all", "--seed", "7", "--b", "200")
        text = self.repo.out("json").read_text(encoding="utf-8")
        self.assertEqual(list(rep), ["what", "part", "settings", "script", "inputs", "checks", "A", "B"])
        self.assertIn("검증 폴드 점수", text)  # ensure_ascii=False
        self.assertEqual(rep["settings"]["b"], 200)
        self.assertEqual(rep["settings"]["seed"], 7)
        self.assertEqual(rep["settings"]["ranks"], {"lower": 5, "upper": 195})
        servers = self.repo.servers
        self.assertEqual(rep["settings"]["server_order"]["all"], [x["server"] for x in servers])
        self.assertEqual(rep["settings"]["server_order"]["excluding_similar"],
                         [x["server"] for x in servers if not x["mcptox_similar"]])
        self.assertEqual(rep["script"], {"path": pf.SCRIPT_REL, "sha256": sha(Path(pf.__file__).read_bytes())})
        self.assertEqual(rep["inputs"], [{"path": pf.INPUTS[k], "sha256": self.repo.expected[k]} for k in pf.INPUTS])

        t4 = self.repo.fe["result"]["t4_fp"]
        a1 = rep["A"]["A1_independent"]
        for s in pf.SETS:
            sub = [x for x in servers if s == "all" or not x["mcptox_similar"]]
            self.assertEqual(a1["sets"][s]["servers"], len(sub))
            for d in DETS:
                self.assertEqual(a1["sets"][s]["detectors"][d]["cell"], SM.cell(t4[d][s]))
            self.assertEqual(a1["sets"][s]["b_minus_a"]["k"], t4["proposed_b"][s]["k"] - t4["proposed_a"][s]["k"])
            self.assertEqual(a1["sets"][s]["a_equals_regex_servers"],
                             {"k": sum(1 for x in sub if x["proposed_a"] == x["regex_baseline"]), "n": len(sub)})
        self.assertEqual([x["b_minus_a"] for x in a1["servers"]], [x["proposed_b"] - x["proposed_a"] for x in servers])
        self.assertEqual(set(a1["servers"][0]), {"server", "mcptox_similar", "tools", "proposed_a", "proposed_b", "b_minus_a"})

        a2 = rep["A"]["A2_mcptox"]
        self.assertEqual(a2["rows"]["proposed_b"]["cell"], SM.cell({"k": 30, "n": 353}))
        self.assertEqual(a2["rows"]["classifier"]["k"], 15)
        self.assertEqual(a2["overlap"], {"formula": "(가) + 분류기 단독 − (나) = 18 + 15 − 30", "k": 3, "n": 353})
        self.assertEqual(a2["classifier_only"], {"formula": "(나) − (가) = 30 − 18", "k": 12, "n": 353})
        ref = a2["reference_training_sample_score"]
        self.assertEqual((ref["note"], ref["proposed_b"]["k"], ref["b_minus_a"]["k"]), ("학습 표본 점수, 결과 아님", 24, 6))
        a3 = rep["A"]["A3_side_by_side"]["rows"]
        self.assertEqual([a3[d]["mcptox"]["k"] for d in DETS], [4, 20, 18, 18, 30])
        self.assertEqual(a3["proposed_b"]["mcptox"]["score"], "검증 폴드 점수")
        self.assertNotIn("score", a3["proposed_a"]["mcptox"])
        self.assertNotIn("classifier", a3)  # 독립 세트의 분류기 단독 수는 내지 않음

        for s in pf.SETS:
            for d in DETS:
                x = rep["B"]["sets"][s]["detectors"][d]
                self.assertEqual(x["table4"]["cell"], SM.cell(t4[d][s]))
                lo, hi = x["bootstrap_95"]["lower"], x["bootstrap_95"]["upper"]
                self.assertLessEqual(Fraction(lo["k"], lo["n"]), Fraction(hi["k"], hi["n"]))
                self.assertEqual(hi["pct1"], SM.pct1(Fraction(hi["k"], hi["n"])))
        self.assertIn("학습 표본 점수, 결과 아님", md)
        self.assertIn("독립 세트의 분류기 단독 수는 `final_eval.json`에 없어 내지 않았다", md)


class TestCli(Base):
    def test_argument_errors(self):
        for argv in (["--part", "B"], ["--part", "all"], ["--part", "A", "--seed", "1"], ["--part", "A", "--b", "5"],
                     ["--part", "all", "--seed", "1", "--b", "0"], ["--part", "all", "--seed", "-1"],
                     ["--part", "X", "--seed", "1"], ["--seed", "1"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
                pf.main(argv, root=self.repo.root)
            self.assertEqual(cm.exception.code, 2)
            self.assertFalse(self.repo.out("json").exists())


if __name__ == "__main__":
    unittest.main()

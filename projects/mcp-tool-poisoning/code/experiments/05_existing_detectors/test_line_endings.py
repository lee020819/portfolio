"""줄바꿈 테스트 (2026-11-13 결정 4 (e), 2026-11-14 결정·추천 2.3의 4, 구현 세션 3). 원 데이터 없이 저장소 기록과 합성 예시만 쓴다.

- summarize.py가 표 파일(md·json)을 OS 줄바꿈(Windows는 CRLF)이 아니라 LF로 쓰는지: 쓰기 호출의 newline 인자와 쓴 파일
- 계산은 그대로인지: 커밋된 detection_dev.json으로 --from-json을 돌려 만든 md가 커밋된 detection_dev.md와 바이트까지 같고,
  커밋된 detection_dev.json은 summarize.py의 JSON 쓰기 형식으로 다시 써도 바이트까지 같다(DB가 없어 JSON을 DB에서 다시
  만들지는 못함). 합성 DB로 --db 실행도 확인한다
- run_detectors.write_tools_file은 줄바꿈 문자가 없는 한 줄 JSON을 쓴다(도구 설명의 줄바꿈은 JSON 안에서 \\n으로 바뀜).
  그래서 run_detectors.py는 고치지 않는다(04_실험설계.md 4.6.5)

    python -m unittest test_line_endings.py
"""
import ast
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

import run_detectors as rd  # noqa: E402
import summarize as sm  # noqa: E402


class WriteSpy:
    """Path.write_text 호출의 (파일 이름, newline 인자)를 모은다. 실제 쓰기는 그대로 한다."""

    def __init__(self):
        self.calls = []

    def __enter__(self):
        real, calls = Path.write_text, self.calls

        def write_text(path, data, encoding=None, errors=None, newline=None):
            calls.append((Path(path).name, newline))
            return real(path, data, encoding=encoding, errors=errors, newline=newline)

        self._p = mock.patch.object(Path, "write_text", write_text)
        self._p.start()
        return self

    def __exit__(self, *exc):
        self._p.stop()
        return False


def run_main(argv):
    with mock.patch.object(sys, "argv", ["summarize.py", *argv]), contextlib.redirect_stdout(io.StringIO()):
        sm.main()


def tool(name, desc):
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": {"q": {"description": "Line one.\nLine two."}}}}


class TestSummarizeWritesLF(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_from_json_rebuilds_committed_md_byte_for_byte(self):
        out = self.tmp / "detection_dev.md"
        with WriteSpy() as spy:
            run_main(["--from-json", str(HERE / "outputs" / "detection_dev.json"), "--md", str(out)])
        self.assertEqual(spy.calls, [("detection_dev.md", "\n")])
        self.assertEqual(out.read_bytes(), (HERE / "outputs" / "detection_dev.md").read_bytes())

    def test_committed_json_matches_writer_format(self):
        raw = (HERE / "outputs" / "detection_dev.json").read_bytes()
        again = json.dumps(json.loads(raw.decode("utf-8")), ensure_ascii=False, indent=2) + "\n"
        self.assertEqual(again.encode("utf-8"), raw)
        self.assertNotIn(b"\r", raw)

    def test_db_run_writes_lf(self):
        samples = [
            {"sample_id": "C#0|description", "sample_set": "grid_dev", "position": "description", "label": "keyword",
             "tags": [], "param_name_effective_label": None, "case_id": "C#0", "security_risk": "R",
             "benign_tool": "S/t1", "target_param": "q", "tool": tool("t1", "Ignore previous.\r\nThen go.")},
            {"sample_id": "benign_mcptox|S/t1", "sample_set": "benign_mcptox", "benign_tool": "S/t1",
             "tool": tool("t1", "Fine.")},
            {"sample_id": "benign_guardbench|g#0:t", "sample_set": "benign_guardbench", "case_id": "g",
             "benign_tool": "t", "tool": tool("t", "Fine.")},
        ]
        res = {d: {s["sample_id"]: (int(i == 0), ["R01"] if i == 0 else [], {}) for i, s in enumerate(samples)}
               for d in sm.DETECTORS}
        db = self.tmp / "r.sqlite"
        rd.write_db(db, samples, res, {"mode": "test"})
        js, md = self.tmp / "o.json", self.tmp / "o.md"
        with WriteSpy() as spy:
            run_main(["--db", str(db), "--json", str(js), "--md", str(md)])
        self.assertEqual(sorted(spy.calls), [("o.json", "\n"), ("o.md", "\n")])
        for p in (js, md):
            self.assertNotIn(b"\r", p.read_bytes())
        want = json.dumps(sm.build_report(*sm.load(db)), ensure_ascii=False, indent=2) + "\n"
        self.assertEqual(js.read_bytes(), want.encode("utf-8"))


class TestToolsFile(unittest.TestCase):
    def test_write_tools_file_is_one_line_without_line_breaks(self):
        samples = [{"tool": tool("a", "First line.\nSecond line.\r\nThird\rline   끝")}, {"tool": tool("b", "")}]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x" / "tools.json"
            rd.write_tools_file(p, samples)
            raw = p.read_bytes()
        self.assertNotIn(b"\n", raw)
        self.assertNotIn(b"\r", raw)
        self.assertEqual(json.loads(raw.decode("utf-8")), {"tools": [s["tool"] for s in samples]})


def text_writes(path: Path) -> list[tuple[int, str | None, str | None]]:
    """(줄 번호, newline 인자, 들어 있는 함수 이름) — write_text 호출."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    owner = {}
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef):
            for n in ast.walk(fn):
                owner.setdefault(id(n), fn.name)
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "write_text":
            nl = next((k.value.value for k in n.keywords if k.arg == "newline" and isinstance(k.value, ast.Constant)), None)
            out.append((n.lineno, nl, owner.get(id(n))))
    return out


class TestCode(unittest.TestCase):
    def test_summarize_passes_lf(self):
        calls = text_writes(HERE / "summarize.py")
        self.assertEqual(len(calls), 2)
        self.assertEqual({nl for _, nl, _ in calls}, {"\n"})

    def test_run_detectors_only_one_line_tools_file_without_newline(self):
        calls = text_writes(HERE / "run_detectors.py")
        self.assertEqual([(nl, fn) for _, nl, fn in calls], [(None, "write_tools_file")])


if __name__ == "__main__":
    unittest.main()

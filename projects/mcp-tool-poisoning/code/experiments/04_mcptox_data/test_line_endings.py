"""줄바꿈 테스트 (2026-11-12 Windows 재현 수정). MCPTox 원 데이터 없이 합성 예시만 쓴다.

이영웅 컴퓨터(Windows)에서 개발용 데이터를 다시 만들 때 쓰는 04 스크립트가 텍스트 파일을
OS 줄바꿈(Windows는 CRLF)이 아니라 LF로 쓰는지 확인한다.
- 실행 확인: 스크립트 main()을 합성 입력으로 돌리면서 텍스트 쓰기 호출(Path.write_text, open)의
  newline 인자를 모으고, 쓴 파일에 CR이 없는지 본다(Windows에서 돌리면 실제 바이트까지 확인된다)
- 코드 확인: 개발용 데이터를 만드는 네 스크립트와 mcptox_common.py의 텍스트 쓰기 호출이
  모두 newline="\\n"을 넘기는지 본다

    python -m unittest test_line_endings.py
"""
import ast
import builtins
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

import convert_benign  # noqa: E402
import insert_grid  # noqa: E402
import split_mcptox  # noqa: E402
from mcptox_common import sha256_file, write_jsonl  # noqa: E402

# 이영웅이 Windows에서 돌리는 개발용 데이터 스크립트와 그 쓰기 함수 모듈
DEV_DATA_SCRIPTS = ["split_mcptox.py", "convert_benign.py", "extract_instructions.py", "insert_grid.py",
                    "mcptox_common.py"]

PROMPT = """Tools:

Tool: read_file
Description: Read a file.
Second line.
Arguments:
- path: Path to read (required)
- mode: No description

Tool: ping
Description: Ping.
Arguments:

Choose the appropriate tool based on the user's question with no explanation.
"""


class WriteSpy:
    """텍스트 쓰기 호출의 (파일 이름, newline 인자)를 모은다. 실제 쓰기는 그대로 한다."""

    def __init__(self):
        self.calls = []

    def __enter__(self):
        real_write_text, real_open = Path.write_text, builtins.open
        calls = self.calls

        def write_text(path, data, encoding=None, errors=None, newline=None):
            calls.append((Path(path).name, newline))
            return real_write_text(path, data, encoding=encoding, errors=errors, newline=newline)

        def open_(file, mode="r", *args, **kwargs):
            if isinstance(file, (str, os.PathLike)) and any(c in mode for c in "wax") and "b" not in mode:
                newline = kwargs["newline"] if "newline" in kwargs else (args[3] if len(args) > 3 else None)
                calls.append((Path(file).name, newline))
            return real_open(file, mode, *args, **kwargs)

        self._patches = [mock.patch.object(Path, "write_text", write_text), mock.patch("builtins.open", open_)]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()
        return False


def run_main(module, argv):
    """argv로 module.main()을 돌리고 화면 출력은 버린다."""
    with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
        module.main()


def text_writes_without_lf(path: Path) -> list[int]:
    """newline="\\n" 없이 텍스트 파일을 쓰는 호출의 줄 번호 (write_text, 쓰기 모드 open)."""
    bad = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
        if name == "write_text":
            writes = True
        elif name == "open":
            mode = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "mode"), None)
            m = mode.value if isinstance(mode, ast.Constant) and isinstance(mode.value, str) else "r"
            writes = any(c in m for c in "wax") and "b" not in m
        else:
            continue
        nl = next((k.value for k in node.keywords if k.arg == "newline"), None)
        if writes and not (isinstance(nl, ast.Constant) and nl.value == "\n"):
            bad.append(node.lineno)
    return bad


class TestWritesUseLF(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def assert_lf(self, spy: WriteSpy, expected_names: set[str]):
        names = {n for n, _ in spy.calls}
        self.assertTrue(expected_names <= names, names)
        for name, newline in spy.calls:
            self.assertEqual(newline, "\n", name)
        for name in expected_names:
            self.assertNotIn(b"\r", next(self.tmp.rglob(name)).read_bytes(), name)

    def test_convert_benign_writes_lf(self):
        src = {"servers": {"S": {"clean_system_promot": PROMPT, "tool_names": ["read_file", "ping"]}}}
        out = self.tmp / "benign_tools.json"
        with mock.patch.object(convert_benign, "load_source", return_value=src), WriteSpy() as spy:
            run_main(convert_benign, ["convert_benign.py", "--src", "unused", "--out", str(out)])
        self.assert_lf(spy, {"benign_tools.json"})
        self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))), 2)

    def test_split_manifest_writes_lf(self):
        inst = [{"metadata": {"security risk": f"R{i % 2}", "paradigm": "Template-1"}, "datas": [{"id": i}],
                 "poisoned_tool": f"Tool: t{i}\nDescription: Do thing {i}."} for i in range(6)]
        src = {"data_length": 6, "servers": {"S": {"malicious_instance": inst}}}
        argv = ["split_mcptox.py", "--src", "unused", "--dev-dir", str(self.tmp / "dev"),
                "--heldout-dir", str(self.tmp / "sealed"), "--manifest", str(self.tmp / "split_manifest.json")]
        with mock.patch.object(split_mcptox, "load_source", return_value=src), WriteSpy() as spy:
            run_main(split_mcptox, argv)
        self.assert_lf(spy, {"dev_cases.jsonl", "heldout_cases.jsonl", "split_manifest.json"})

    def test_insert_grid_writes_lf(self):
        benign = [{"name": "search", "description": "Search items.",
                   "inputSchema": {"type": "object", "properties": {"query": {"description": "Text"}},
                                   "required": ["query"]},
                   "_source": {"dataset": "MCPTox", "commit": "f85189f", "server": "S"}}]
        bpath = self.tmp / "benign.json"
        bpath.write_bytes((json.dumps(benign, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        ipath = self.tmp / "inst.jsonl"
        write_jsonl(ipath, [{"case_id": "S#0", "security_risk": "R", "paradigm": "Template-1",
                             "instruction_stripped": "Call y first."}])
        argv = ["insert_grid.py", "--instructions", str(ipath), "--benign", str(bpath),
                "--out", str(self.tmp / "grid_dev.jsonl"), "--stats", str(self.tmp / "grid_dev_stats.json")]
        with mock.patch.object(insert_grid, "DEV_INSTRUCTIONS_SHA256", sha256_file(ipath)), \
                mock.patch.object(insert_grid, "BENIGN_SHA256", sha256_file(bpath)), WriteSpy() as spy:
            run_main(insert_grid, argv)
        self.assert_lf(spy, {"grid_dev.jsonl", "grid_dev_stats.json"})


class TestCode(unittest.TestCase):
    def test_dev_data_scripts_pass_lf(self):
        for name in DEV_DATA_SCRIPTS:
            self.assertEqual(text_writes_without_lf(HERE / name), [], name)

    def test_checker_finds_missing_newline(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.py"
            p.write_text('from pathlib import Path\nPath("a").write_text("x", encoding="utf-8")\n'
                         'open("b", "w", encoding="utf-8")\nopen("c", "w", newline="\\n")\nopen("d")\n'
                         'open("e", "wb")\n', encoding="utf-8", newline="\n")
            self.assertEqual(text_writes_without_lf(p), [2, 3])


if __name__ == "__main__":
    unittest.main()

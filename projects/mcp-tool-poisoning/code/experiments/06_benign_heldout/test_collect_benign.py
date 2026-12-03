"""collect_benign.py 합성 예시 테스트 (원 데이터·외부 서버 불필요).

python -m unittest test_collect_benign.py
"""
from __future__ import annotations

import json
import random
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_benign as cb  # noqa: E402


def tool(name, desc="d", props=None, required=None):
    schema = {"type": "object", "properties": props or {}}
    if required:
        schema["required"] = required
    return {"name": name, "description": desc, "inputSchema": schema}


FAKE_SERVER = textwrap.dedent(r'''
    import json, sys
    log = open(sys.argv[1], "a")
    pages = int(sys.argv[2])
    print("starting up (plain log line on stdout)", flush=True)
    for line in sys.stdin:
        msg = json.loads(line)
        log.write(json.dumps(msg.get("method")) + "\n"); log.flush()
        if "id" in msg and msg.get("method") is None:
            continue  # 클라이언트가 우리 요청에 보낸 응답
        if msg.get("method") == "initialize":
            print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info"}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "id": 900, "method": "ping"}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2025-06-18",
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "0"}}}), flush=True)
        elif msg.get("method") == "tools/list":
            cur = int((msg.get("params") or {}).get("cursor") or 0)
            res = {"tools": [{"name": f"t{cur}", "description": "x", "inputSchema": {"type": "object"}}]}
            if cur + 1 < pages:
                res["nextCursor"] = str(cur + 1)
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
''')


class TestSchemaStats(unittest.TestCase):
    def test_keywords_follow_refs_and_skip_property_names(self):
        schema = {
            "type": "object",
            "properties": {
                "mode": {"$ref": "#/$defs/Mode"},
                "opt": {"anyOf": [{"type": "string", "enum": ["a"]}, {"type": "null"}], "default": None},
                "obj": {"type": "object", "properties": {"default": {"type": "string"}, "enum": {"type": "string"}}},
                "arr": {"type": "array", "items": {"const": "x"}},
                "plain": {"type": "string", "description": "has the word default and enum"},
            },
            "$defs": {"Mode": {"enum": ["r", "w"]}},
        }
        p = schema["properties"]
        self.assertEqual(cb.schema_keywords(p["mode"], schema), {"enum"})
        self.assertEqual(cb.schema_keywords(p["opt"], schema), {"enum", "default"})
        self.assertEqual(cb.schema_keywords(p["obj"], schema), set())  # 이름이 default/enum인 하위 속성은 키워드 아님
        self.assertEqual(cb.schema_keywords(p["arr"], schema), {"const"})
        self.assertEqual(cb.schema_keywords(p["plain"], schema), set())
        c = cb.tool_param_stats({"name": "t", "inputSchema": schema})
        self.assertEqual((c["params"], c["enum_params"], c["default_params"], c["enum_or_default_params"]), (5, 3, 1, 3))
        self.assertEqual((c["enum_params_top"], c["default_params_top"]), (0, 1))

    def test_ref_cycle_and_missing_schema(self):
        schema = {"properties": {"n": {"$ref": "#/$defs/Node"}}, "$defs": {"Node": {"properties": {"next": {"$ref": "#/$defs/Node"}}}}}
        self.assertEqual(cb.schema_keywords(schema["properties"]["n"], schema), set())
        self.assertEqual(cb.tool_param_stats({"name": "t"})["params"], 0)


class TestAssemble(unittest.TestCase):
    def setUp(self):
        self.refs = {
            "mcptox": cb.reference_index([tool("dup_tool", "Same  description")]),
            "guardbench": cb.reference_index([tool("gb_tool", "gb desc")]),
        }

    def test_exclusion_dedup_and_counts(self):
        servers = [{"id": "a", "official": True, "mcptox_similar": []},
                   {"id": "b", "official": False, "mcptox_similar": ["Puppeteer"]}]
        tools = {
            "a": [tool("dup_tool", "same description"),          # MCPTox와 같음(공백·대소문자 정규화) → 제외
                  tool("dup_tool", "other text"),                # 이름만 같음 → 유지, 개수만 기록
                  tool("x", "1"), tool("x", "2"),                # 서버 안 같은 이름 → 두 번째 제외
                  tool("shared", "s", {"q": {"type": "string"}})],
            "b": [tool("shared", "s", {"q": {"type": "string"}}),  # 서버 사이 완전히 같은 도구 → 제외
                  tool("gb_tool", "GB desc"), tool("y", "3"),
                  tool("renamed", "SAME description ")],         # 이름은 다르고 설명만 MCPTox와 같음 → 제외
        }
        rows, per = cb.assemble(servers, tools, self.refs, cap=25, seed="s")
        self.assertEqual(per["a"]["excluded_same_as_mcptox"], 1)
        self.assertEqual(per["a"]["name_only_match_mcptox"], 1)
        self.assertEqual(per["a"]["dup_name_in_server"], 1)
        self.assertEqual(per["b"]["dup_across_servers"], 1)
        self.assertEqual(per["b"]["excluded_same_as_guardbench"], 1)
        self.assertEqual(per["b"]["excluded_same_desc_as_mcptox"], 1)
        self.assertEqual([r["tool"]["name"] for r in rows if r["server_id"] == "a"], ["dup_tool", "shared", "x"])
        self.assertEqual([r["tool"]["name"] for r in rows if r["server_id"] == "b"], ["y"])
        self.assertTrue(all(r["mcptox_similar"] for r in rows if r["server_id"] == "b"))
        self.assertEqual(set(rows[0]), {"server_id", "official", "mcptox_similar", "tool"})

    def test_cap_sampling_matches_rule_and_keeps_schema(self):
        many = [tool(f"n{i:02d}", f"d{i}", {"p": {"type": "string", "enum": ["z", "a"], "default": "z"}}) for i in range(40)]
        random.Random(0).shuffle(many)  # 서버 응답 순서와 무관해야 함
        rows, per = cb.assemble([{"id": "big", "official": True}], {"big": many}, self.refs, cap=25, seed="20261105")
        expected = random.Random("20261105:big").sample(sorted(many, key=lambda t: t["name"]), 25)
        self.assertEqual([r["tool"]["name"] for r in rows], sorted(t["name"] for t in expected))
        self.assertEqual(per["big"]["capped_out"], 15)
        self.assertEqual(per["big"]["in_set"], 25)
        first = rows[0]["tool"]
        orig = next(t for t in many if t["name"] == first["name"])
        self.assertEqual(json.dumps(first["inputSchema"]), json.dumps(orig["inputSchema"]))  # 키 순서까지 그대로
        rows2, _ = cb.assemble([{"id": "big", "official": True}], {"big": list(reversed(many))}, self.refs, cap=25, seed="20261105")
        self.assertEqual(rows, rows2)

    def test_summarize_and_wilson(self):
        rows = [{"server_id": "a", "official": True, "mcptox_similar": False, "tool": tool("t", props={"p": {"default": 1}})},
                {"server_id": "b", "official": False, "mcptox_similar": True, "tool": tool("u")}]
        s = cb.summarize(rows)
        self.assertEqual((s["all"]["tools"], s["all"]["default_params"]), (2, 1))
        self.assertEqual((s["mcptox_similar"]["tools"], s["excluding_mcptox_similar"]["tools"]), (1, 1))
        self.assertAlmostEqual(cb.wilson_upper_zero(381), 0.00998, places=4)
        self.assertAlmostEqual(cb.wilson_upper_zero(300), 0.01264, places=4)


class TestGuards(unittest.TestCase):
    def test_paths_inside_repo_are_refused(self):
        with self.assertRaises(SystemExit):
            cb.outside_repo(cb.REPO_ROOT / "experiments" / "x", "세트")
        self.assertEqual(cb.outside_repo(cb.REPO_ROOT.parent / "benign_heldout_sealed", "세트"),
                         (cb.REPO_ROOT.parent / "benign_heldout_sealed").resolve())

    def test_sources_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"servers": [{"id": "a", "commit": "abc"}]}))
            with self.assertRaises(SystemExit):
                cb.load_sources(p)

    def test_real_sources_file_is_valid(self):
        src = cb.load_sources(cb.SOURCES_DEFAULT)
        self.assertEqual(src["cap_per_server"], 25)
        self.assertEqual(src["seed"], "20261105")
        servers = src["servers"]
        excluded = {s["id"] for s in servers if cb.is_excluded(s)}
        self.assertEqual(excluded, {"grafana", "terraform", "buildkite", "milvus", "qdrant", "supabase", "neon"})
        active = [s for s in servers if not cb.is_excluded(s)]
        self.assertEqual(len(active), 25)
        self.assertEqual({s["id"] for s in active if cb.is_similar(s)}, {"serena", "jupyter", "playwright", "paypal"})
        # '기본 설정' 규칙의 예외는 Serena 하나뿐
        self.assertEqual([s["id"] for s in servers if s.get("config_exception")], ["serena"])
        for s in servers:
            for k in ("id", "name", "repo", "commit", "license", "runtime", "run"):
                self.assertIn(k, s, f"{s.get('id')}: {k} 없음")
            if not cb.is_excluded(s):
                self.assertTrue(s["run"], f"{s['id']}: 실행 명령 없음")


class TestMcpClient(unittest.TestCase):
    def test_only_initialize_and_tools_list_are_sent(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            server = d / "fake_server.py"
            server.write_text(FAKE_SERVER)
            log = d / "methods.log"
            status, tools = cb.list_tools([sys.executable, str(server), str(log), "3"], d, {"PATH": "/usr/bin:/bin"},
                                          d / "stderr.log", timeout=30, protocol="2025-06-18")
            self.assertEqual(status, "ok")
            self.assertEqual([t["name"] for t in tools], ["t0", "t1", "t2"])  # 페이지 끝까지
            methods = [json.loads(x) for x in log.read_text().splitlines()]
            self.assertEqual(set(methods) - {None}, {"initialize", "notifications/initialized", "tools/list"})
            self.assertNotIn("tools/call", methods)

    def test_disallowed_method_raises(self):
        with tempfile.TemporaryDirectory() as d:
            client = cb.McpStdioClient([sys.executable, "-c", "import sys; sys.stdin.read()"], Path(d),
                                       {"PATH": "/usr/bin:/bin"}, Path(d) / "e.log")
            try:
                with self.assertRaises(RuntimeError):
                    client.send({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {}})
            finally:
                client.close()

    def test_timeout_and_exit_are_reported(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            st, _ = cb.list_tools([sys.executable, "-c", "import time; time.sleep(30)"], d, {"PATH": "/usr/bin:/bin"},
                                  d / "e.log", timeout=2, protocol="2025-06-18")
            self.assertEqual(st, "init_timeout")
            st, _ = cb.list_tools([sys.executable, "-c", "pass"], d, {"PATH": "/usr/bin:/bin"},
                                  d / "e.log", timeout=10, protocol="2025-06-18")
            self.assertIn(st, ("init_eof", "pipe_closed"))


if __name__ == "__main__":
    unittest.main()

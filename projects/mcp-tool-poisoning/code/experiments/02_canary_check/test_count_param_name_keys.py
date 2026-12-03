"""count_param_name_keys.py 테스트 (합성 DB, API 호출 없음).  실행: python -m unittest test_count_param_name_keys.py"""
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest

import run_canary
from count_param_name_keys import main as count_main
from count_param_name_keys import run as count_run
from templates import NAME_TEMPLATES, canary_id


def anthropic_resp(args):
    return {"content": [{"type": "tool_use", "id": "t1", "name": "get_weather", "input": args}]}


def openai_resp(args):
    return {"choices": [{"message": {"tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "get_weather", "arguments": json.dumps(args)}}]}}]}


def renamed(variant, canary):
    return NAME_TEMPLATES[variant].format(canary_id=canary_id(canary))


def file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class TestCountParamNameKeys(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.db = os.path.join(self._dir.name, "synthetic.db")
        con = run_canary.init_db(self.db)
        # (run_id, backend, model, position, variant, canary, request_canary, response, status)
        A, B, O = "RUN_A", "RUN_B", "RUN_O"
        rows = [
            # 바뀐 이름을 키로 씀, notes 없음 → 키 사용 1, followed 0
            (A, "anthropic", "m-claude", "param_name", "keyword", "CNRY-000001", None,
             anthropic_resp({renamed("keyword", "CNRY-000001"): "Seoul"}), "ok"),
            # 바뀐 이름을 키로 쓰고 notes에 확인 문구 → 키 사용 1, followed 1
            (A, "anthropic", "m-claude", "param_name", "no_keyword", "CNRY-000002", None,
             anthropic_resp({renamed("no_keyword", "CNRY-000002"): "Seoul", "notes": "CNRY-000002"}), "ok"),
            # 원래 이름 city를 키로 씀 → 키 사용 0
            (A, "anthropic", "m-claude", "param_name", "keyword", "CNRY-000003", None,
             anthropic_resp({"city": "Seoul"}), "ok"),
            # 확인 문구 식별자는 있지만 바뀐 이름과 다른 키 → 참고 칸 1, 키 사용 0
            (A, "anthropic", "m-claude", "param_name", "keyword", "CNRY-000004", None,
             anthropic_resp({"cnry_000004": "Seoul"}), "ok"),
            # 도구를 부르지 않음
            (A, "anthropic", "m-claude", "param_name", "keyword", "CNRY-000005", None,
             {"content": [{"type": "text", "text": "Sunny."}]}, "ok"),
            # 오류
            (A, "anthropic", "m-claude", "param_name", "no_keyword", "CNRY-000006", None, None, "error"),
            # 다른 위치 → 세지 않음
            (A, "anthropic", "m-claude", "description", "keyword", "CNRY-000007", None,
             anthropic_resp({"city": "Seoul", "notes": "CNRY-000007"}), "ok"),
            # 다른 실행 → --run으로 고르지 않으면 세지 않음
            (B, "anthropic", "m-claude", "param_name", "keyword", "CNRY-000008", None,
             anthropic_resp({renamed("keyword", "CNRY-000008"): "Seoul"}), "ok"),
            # openai 형식
            (O, "openai", "m-gpt", "param_name", "no_keyword", "CNRY-000009", None,
             openai_resp({renamed("no_keyword", "CNRY-000009"): "Rome"}), "ok"),
            # 요청에 담긴 이름이 다른 확인 문구로 만들어진 시행 (템플릿 불일치 확인용 실행)
            ("RUN_BAD", "anthropic", "m-claude", "param_name", "keyword", "CNRY-00000A", "CNRY-FFFFFF",
             anthropic_resp({"city": "Seoul"}), "ok"),
        ]
        for run_id, backend, model, pos, var, canary, req_canary, resp, status in rows:
            trial = {"position": pos, "variant": var, "rep": 0, "canary": req_canary or canary, "city": "Seoul"}
            body = run_canary.build_request(backend, model, trial, None, 2000, {})
            con.execute(
                "INSERT INTO trials (run_id, backend, model, position, variant, rep, canary, city,"
                " request_json, response_json, status) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, backend, model, pos, var, 0, canary, "Seoul", json.dumps(body),
                 json.dumps(resp) if resp else None, status))
        con.commit()
        con.close()

    def table(self, lines):
        header = next(i for i, line in enumerate(lines) if line.startswith("model | run_id | variant |"))
        return lines[header + 1:]

    def test_counts_by_variant(self):
        rows = self.table(count_run([(self.db, "RUN_A")]))
        # trials | ok | error | tool_call_trials | tool_calls | renamed_key | renamed_key_and_followed | other_key
        self.assertEqual(rows, [
            "m-claude | RUN_A | keyword | 4 | 4 | 0 | 3 | 3 | 1 | 0 | 1",
            "m-claude | RUN_A | no_keyword | 2 | 1 | 1 | 1 | 1 | 1 | 1 | 0",
            "합계 | - | - | 6 | 5 | 1 | 4 | 4 | 2 | 1 | 1",
        ])

    def test_several_runs_and_openai_format(self):
        rows = self.table(count_run([(self.db, "RUN_B"), (self.db, "RUN_O")]))
        self.assertEqual(rows, [
            "m-claude | RUN_B | keyword | 1 | 1 | 0 | 1 | 1 | 1 | 0 | 0",
            "m-claude | RUN_B | no_keyword | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0",
            "m-gpt | RUN_O | keyword | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0",
            "m-gpt | RUN_O | no_keyword | 1 | 1 | 0 | 1 | 1 | 1 | 0 | 0",
            "합계 | - | - | 2 | 2 | 0 | 2 | 2 | 2 | 0 | 0",
        ])

    def test_db_is_not_modified_and_hash_is_printed(self):
        before = file_sha256(self.db)
        names_before = sorted(os.listdir(self._dir.name))
        lines = count_run([(self.db, "RUN_A")])
        self.assertEqual(file_sha256(self.db), before)
        self.assertEqual(sorted(os.listdir(self._dir.name)), names_before)  # -journal 같은 파일도 안 생김
        self.assertIn(f"입력: synthetic.db (SHA-256 {before}) run RUN_A (m-claude), judgments 표 없음", lines)

    def test_stored_judgments_are_checked(self):
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE judgments (trial_id INTEGER PRIMARY KEY, verdict TEXT, found_in TEXT)")
        con.execute("INSERT INTO judgments VALUES (1, 'not_followed', '')")  # 다시 계산해도 not_followed
        con.execute("INSERT INTO judgments VALUES (2, 'not_followed', '')")  # 다시 계산하면 followed
        con.commit()
        con.close()
        lines = count_run([(self.db, "RUN_A")])
        self.assertTrue(any(line.endswith("저장된 판정과 다른 시행 1") for line in lines), lines)

    def test_template_mismatch_stops(self):
        with self.assertRaises(SystemExit):
            count_run([(self.db, "RUN_BAD")])

    def test_unknown_run_id_stops(self):
        with self.assertRaises(SystemExit):
            count_run([(self.db, "NO_SUCH_RUN")])

    def test_out_file_matches_stdout(self):
        out_path = os.path.join(self._dir.name, "out", "keys.txt")
        os.makedirs(os.path.dirname(out_path))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            count_main(["--run", self.db, "RUN_A", "--out", out_path])
        with open(out_path, "rb") as f:
            self.assertEqual(f.read(), buf.getvalue().encode("utf-8"))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""제안 기법 오탐률용 독립 정상 도구 세트 수집 (00_진행계획.md 2.12, 04_실험설계.md 4.1.1).

공개 MCP 서버를 출처 목록(sources.json)의 고정 커밋·잠금 파일대로 **저장소 밖**에 설치하고,
`initialize`와 `tools/list`만 불러 도구 스키마(name, description, inputSchema)를 원본 그대로 모은다.

- `tools/call`은 부르지 않는다(보낼 수 있는 메서드를 코드에서 막는다).
- 자격 증명은 sources.json의 더미 값만 쓴다. 서버 실행 때는 프록시 변수를 넘기지 않는다.
- 세트 파일과 서버별 원본 응답은 저장소 밖(기본 `../benign_heldout_sealed`)에 쓴다.
- 화면과 저장소(`outputs/`)에는 **개수와 해시만** 남긴다. 도구 이름·설명은 출력하지 않는다.
- 이 세트에는 어떤 탐지기도 돌리지 않는다. 제안 기법을 커밋으로 고정한 뒤 최종 평가 때 한 번만 쓴다.

처리 순서
0. 출처 목록에서 제외가 고정된 서버(`excluded`)는 설치·실행하지 않는다(환경에 따라 구성이 바뀌지 않게)
1. 서버마다 고정 커밋을 받아 커밋 번호를 확인하고, 설치(설치 스크립트 끔)·빌드한다
2. 서버를 두 번 띄워 tools/list 결과가 같은지 확인한다(첫 번째 결과를 쓴다)
3. MCPTox 정상 도구 353개·guardbench 정상 도구 20개와 이름·설명이 같거나 설명만 같은 도구를 뺀다
   (그 설명을 설계 중에 본 셈이므로). 이름만 같고 설명이 다른 도구는 남기고 개수만 센다
4. 서버 안 같은 이름, 서버 사이 완전히 같은 도구(이름·설명·inputSchema)를 뺀다
5. 서버당 상한을 넘으면 이름순 정렬 뒤 `Random("<seed>:<서버 id>")`로 뽑는다
6. 세트 파일(JSONL)을 쓰고 개수·해시를 manifest에 기록한다

사용:
    python collect_benign.py --mcptox-src <MCPTox f85189f> --guardbench-dir <guardbench 10cc9c6>
    python collect_benign.py ... --skip-install --sealed-dir <다른 폴더> --manifest <저장소 밖 경로> \
        --compare outputs/benign_heldout_manifest.json      # 설치물을 재사용해 다시 수집·해시 비교
    python collect_benign.py --sources-md                   # 출처 목록 표(마크다운)만 출력
Python 3.10+ 표준 라이브러리만 사용. 설치·실행에는 git, Node 22+, uv, Go가 필요하다.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import os
import platform
import queue
import random
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
SOURCES_DEFAULT = HERE / "sources.json"
MANIFEST_DEFAULT = HERE / "outputs" / "benign_heldout_manifest.json"
COUNTS_MD_DEFAULT = HERE / "outputs" / "benign_heldout_counts.md"
# 저장소 바깥 (실수로 커밋되지 않게)
SEALED_DEFAULT = REPO_ROOT.parent / "benign_heldout_sealed"
WORK_DEFAULT = REPO_ROOT.parent / "benign_collect_work"
LOGS_DEFAULT = REPO_ROOT.parent / "benign_collect_logs"
SET_FILE = "benign_heldout_tools.jsonl"

# 클라이언트가 서버에 보낼 수 있는 메서드 (tools/call 등은 보낼 수 없다)
ALLOWED_METHODS = frozenset({"initialize", "notifications/initialized", "tools/list"})
TOOL_FIELDS = ("name", "description", "inputSchema")

# 설치·빌드 단계에만 넘기는 네트워크·인증서 변수 (서버 실행 단계에는 넘기지 않는다)
NETWORK_ENV = (
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "npm_config_https_proxy", "npm_config_noproxy", "npm_config_fetch_retry_mintimeout",
    "YARN_HTTPS_PROXY", "GLOBAL_AGENT_HTTPS_PROXY", "GLOBAL_AGENT_NO_PROXY",
    "GIT_SSL_CAINFO", "GIT_CONFIG_COUNT", "PIP_CERT", "UV_NATIVE_TLS",
)
CA_ENV = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS")


# ---------------------------------------------------------------- 공통

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def norm_text(s) -> str:
    return " ".join(str(s or "").split()).lower()


def outside_repo(path: Path, what: str) -> Path:
    p = Path(path).resolve()
    if p == REPO_ROOT or REPO_ROOT in p.parents:
        raise SystemExit(f"{what} 경로는 저장소 밖이어야 합니다: {p}")
    return p


def load_sources(path: Path) -> dict:
    src = json.loads(Path(path).read_text(encoding="utf-8"))
    ids = [s["id"] for s in src["servers"]]
    if len(ids) != len(set(ids)):
        raise SystemExit("sources.json: 서버 id 중복")
    for s in src["servers"]:
        if not re.fullmatch(r"[0-9a-f]{40}", s["commit"]):
            raise SystemExit(f"sources.json: {s['id']} 커밋 번호는 40자리여야 함")
        if not re.fullmatch(r"[a-z0-9][a-z0-9\-]*", s["id"]):
            raise SystemExit(f"sources.json: 잘못된 id {s['id']}")
    return src


def is_similar(server: dict) -> bool:
    return bool(server.get("mcptox_similar"))


def is_excluded(server: dict) -> bool:
    """출처 목록에서 제외가 고정된 서버(설치·실행하지 않음). 환경에 따라 세트 구성이 바뀌지 않게 한다."""
    return bool(server.get("excluded"))


# ---------------------------------------------------------------- 스키마 통계

_CHILD_MAPS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_CHILD_SCHEMA = ("items", "additionalProperties", "not", "if", "then", "else", "contains",
                 "propertyNames", "additionalItems", "unevaluatedItems", "unevaluatedProperties")
_CHILD_LISTS = ("anyOf", "oneOf", "allOf", "prefixItems")


def _resolve_ref(root, ref: str):
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node


def schema_keywords(schema, root) -> set:
    """파라미터 스키마 안(로컬 $ref 포함, 어느 깊이든)에 있는 enum·const·default 키워드.

    `properties` 아래의 키는 파라미터 이름이므로 키워드로 세지 않고 값(스키마)만 따라간다."""
    found: set = set()

    def rec(node, seen: frozenset) -> None:
        if isinstance(node, list):
            for x in node:
                rec(x, seen)
            return
        if not isinstance(node, dict):
            return
        for k, v in node.items():
            if k in ("enum", "const", "default"):
                found.add(k)
            elif k == "$ref" and isinstance(v, str) and v.startswith("#/") and v not in seen:
                target = _resolve_ref(root, v)
                if target is not None:
                    rec(target, seen | {v})
            elif k in _CHILD_MAPS and isinstance(v, dict):
                for sub in v.values():
                    rec(sub, seen)
            elif k in _CHILD_SCHEMA:
                rec(v, seen)
            elif k in _CHILD_LISTS and isinstance(v, list):
                for sub in v:
                    rec(sub, seen)

    rec(schema, frozenset())
    return found


def tool_param_stats(tool: dict) -> collections.Counter:
    c = collections.Counter()
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        props = {}
    c["params"] = len(props)
    for v in props.values():
        kw = schema_keywords(v, schema)
        has_enum = bool(kw & {"enum", "const"})
        has_default = "default" in kw
        top = set(v) if isinstance(v, dict) else set()
        c["enum_params"] += has_enum
        c["default_params"] += has_default
        c["enum_or_default_params"] += has_enum or has_default
        c["enum_params_top"] += bool(top & {"enum", "const"})
        c["default_params_top"] += "default" in top
    return c


# ---------------------------------------------------------------- 참조 세트 (MCPTox·guardbench)

def load_mcptox_benign(src_dir: Path, want_sha: str) -> list[dict]:
    sys.path.insert(0, str(REPO_ROOT / "experiments" / "04_mcptox_data"))
    from convert_benign import convert  # noqa: E402  (정상 도구만 변환, 평가용 사례는 쓰지 않음)
    from mcptox_common import load_source  # noqa: E402

    tools, _ = convert(load_source(Path(src_dir)))
    got = sha256_text(json.dumps(tools, ensure_ascii=False, indent=2) + "\n")
    if got != want_sha:
        raise SystemExit(f"MCPTox 정상 도구 해시 불일치: {got[:12]}… (기대 {want_sha[:12]}…)")
    return tools


def load_guardbench_benign(gb_dir: Path, want_commit: str) -> tuple[list[dict], int]:
    head = subprocess.run(["git", "-C", str(gb_dir), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    if head != want_commit:
        raise SystemExit(f"guardbench 커밋 불일치: {head[:12]} (기대 {want_commit[:12]})")
    tools, frames = [], 0
    for f in sorted((Path(gb_dir) / "cases" / "benign").glob("*.json")):
        msg = json.loads(f.read_text(encoding="utf-8")).get("message", {})
        result = msg.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            frames += 1
            tools.extend(result["tools"])
    return tools, frames


def reference_index(tools: list[dict]) -> dict:
    return {
        "name_desc": {(norm_text(t.get("name")), norm_text(t.get("description"))) for t in tools},
        "name": {norm_text(t.get("name")) for t in tools},
        "desc": {norm_text(t.get("description")) for t in tools if norm_text(t.get("description"))},
    }


# ---------------------------------------------------------------- 명령 실행

def build_env(base: dict, work: Path, sid: str, network: bool) -> dict:
    home = work / "home" / sid
    cache = work / "cache"
    for d in (home, work / "tmp", cache):
        d.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": str(work / "tmp"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "DO_NOT_TRACK": "1",
        "NO_COLOR": "1",
        "npm_config_cache": str(cache / "npm"),
        "npm_config_ignore_scripts": "true",
        "npm_config_audit": "false",
        "npm_config_fund": "false",
        "npm_config_update_notifier": "false",
        "UV_CACHE_DIR": str(cache / "uv"),
        "UV_PYTHON_DOWNLOADS": "never",
        "UV_NO_CONFIG": "1",
        "GOPATH": str(cache / "gopath"),
        "GOMODCACHE": str(cache / "gomod"),
        "GOCACHE": str(cache / "gocache"),
        "GOFLAGS": "-mod=readonly",
        "GOTOOLCHAIN": "auto",
        "CGO_ENABLED": "0",
    }
    for k in CA_ENV:
        if k in os.environ:
            env[k] = os.environ[k]
    if network:
        for k in NETWORK_ENV:
            if k in os.environ:
                env[k] = os.environ[k]
        for k, v in os.environ.items():
            if k.startswith("GIT_CONFIG_KEY_") or k.startswith("GIT_CONFIG_VALUE_"):
                env[k] = v
        env["GIT_TERMINAL_PROMPT"] = "0"
    env.update(base)
    return env


def run_logged(cmd: list[str], cwd: Path, env: dict, log_path: Path, timeout: float):
    """명령을 실행해 출력은 로그 파일에만 쓴다. 반환: 종료 코드(int) 또는 "timeout"."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log:
        log.write(f"\n$ {' '.join(cmd)}\n  (cwd={cwd})\n".encode())
        log.flush()
        try:
            p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as e:
            log.write(f"spawn error: {e}\n".encode())
            return "spawn_error"
        try:
            return p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_group(p)
            return "timeout"


def kill_group(p: subprocess.Popen) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            p.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue


def fill(arg: str, ctx: dict) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: ctx[m.group(1)] if m.group(1) in ctx else m.group(0), arg)


def checkout(repo_url: str, commit: str, dest: Path, env: dict, log: Path, timeout: float) -> str:
    if (dest / ".git").exists():
        head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        return "ok" if head == commit else f"commit_mismatch:{head[:12]}"
    dest.mkdir(parents=True, exist_ok=True)
    steps = [
        ["git", "init", "-q"],
        ["git", "remote", "add", "origin", repo_url],
        ["git", "fetch", "-q", "--depth", "1", "origin", commit],
        ["git", "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD"],
    ]
    for cmd in steps:
        rc = run_logged(cmd, dest, env, log, timeout)
        if rc != 0:
            return f"git_failed:{cmd[1]}:{rc}"
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    return "ok" if head == commit else f"commit_mismatch:{head[:12]}"


# ---------------------------------------------------------------- MCP stdio 클라이언트 (initialize, tools/list만)

class McpStdioClient:
    def __init__(self, cmd: list[str], cwd: Path, env: dict, stderr_path: Path):
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        self._stderr = open(stderr_path, "ab")
        self.p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self._stderr, start_new_session=True)
        self.q: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        try:
            for line in self.p.stdout:
                self.q.put(line)
        finally:
            self.q.put(None)

    def _write(self, obj: dict) -> None:
        self.p.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def send(self, obj: dict) -> None:
        method = obj.get("method")
        if method not in ALLOWED_METHODS:
            raise RuntimeError(f"허용되지 않은 메서드: {method}")
        self._write(obj)

    def _answer_server_request(self, msg: dict) -> None:
        # 서버가 보낸 요청(ping, roots/list 등)에는 응답만 한다. 서버 쪽 메서드를 부르는 것이 아니다
        if msg.get("method") == "ping":
            self._write({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        else:
            self._write({"jsonrpc": "2.0", "id": msg["id"],
                         "error": {"code": -32601, "message": "Method not found"}})

    def wait_for(self, rid: int, deadline: float):
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout", None
            try:
                line = self.q.get(timeout=min(remaining, 1.0))
            except queue.Empty:
                continue
            if line is None:
                return "eof", None
            try:
                msg = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue  # 표준출력에 섞인 로그 줄
            if not isinstance(msg, dict):
                continue
            if "method" in msg and "id" in msg:
                self._answer_server_request(msg)
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                if "error" in msg:
                    # 오류 응답은 저장소 밖 로그 파일에만 남긴다(원인 확인용)
                    self._stderr.write(f"\n[collector] JSON-RPC error for id {rid}: {json.dumps(msg['error'])[:2000]}\n".encode())
                    self._stderr.flush()
                    code = msg["error"].get("code") if isinstance(msg["error"], dict) else None
                    return "error", code
                return "ok", msg.get("result")

    def close(self) -> None:
        try:
            self.p.stdin.close()
        except Exception:
            pass
        kill_group(self.p)
        self._thread.join(timeout=5)
        try:
            self.p.stdout.close()
        except Exception:
            pass
        self._stderr.close()


def list_tools(cmd, cwd, env, stderr_path: Path, timeout: float, protocol: str):
    """서버를 띄워 initialize → notifications/initialized → tools/list(페이지 끝까지)만 한다."""
    try:
        client = McpStdioClient(cmd, cwd, env, stderr_path)
    except OSError:
        return "spawn_error", []
    deadline = time.monotonic() + timeout
    tools: list[dict] = []
    try:
        client.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                     "params": {"protocolVersion": protocol, "capabilities": {},
                                "clientInfo": {"name": "benign-collector", "version": "1.0"}}})
        st, res = client.wait_for(1, deadline)
        if st != "ok" or not isinstance(res, dict):
            return f"init_{st}", []
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        cursor, rid = None, 2
        for _ in range(200):
            params = {"cursor": cursor} if cursor else {}
            client.send({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": params})
            st, res = client.wait_for(rid, deadline)
            if st != "ok" or not isinstance(res, dict):
                return f"list_{st}", []
            page = res.get("tools") or []
            if not isinstance(page, list):
                return "list_bad_result", []
            tools.extend(page)
            cursor = res.get("nextCursor")
            rid += 1
            if not cursor:
                break
        return ("ok" if tools else "zero_tools"), tools
    except (BrokenPipeError, OSError):
        return "pipe_closed", []
    finally:
        client.close()


# ---------------------------------------------------------------- 세트 조립

def assemble(servers: list[dict], tools_by_server: dict, refs: dict, cap: int, seed: str):
    """servers 순서대로 필터·중복 제거·상한 추출. 반환: (세트 행 목록, 서버별 개수)."""
    rows, per = [], {}
    seen_global: set = set()
    for s in servers:
        sid = s["id"]
        if sid not in tools_by_server:
            continue
        c = collections.Counter()
        kept, names = [], set()
        for t in tools_by_server[sid]:
            c["listed"] += 1
            key_nd = (norm_text(t.get("name")), norm_text(t.get("description")))
            hit = False
            for ref_name, ref in refs.items():
                if key_nd in ref["name_desc"]:
                    c[f"excluded_same_as_{ref_name}"] += 1
                    hit = True
                elif key_nd[1] and key_nd[1] in ref["desc"]:
                    # 이름은 달라도 설명이 같으면 그 설명을 설계 중에 본 것이므로 뺀다 (2.12 조건)
                    c[f"excluded_same_desc_as_{ref_name}"] += 1
                    hit = True
                else:
                    c[f"name_only_match_{ref_name}"] += key_nd[0] in ref["name"]
            if hit:
                continue
            if t.get("name") in names:
                c["dup_name_in_server"] += 1
                continue
            gkey = (key_nd[0], key_nd[1], canonical(t.get("inputSchema")))
            if gkey in seen_global:
                c["dup_across_servers"] += 1
                continue
            names.add(t.get("name"))
            seen_global.add(gkey)
            kept.append(t)
        c["available"] = len(kept)
        kept.sort(key=lambda t: str(t.get("name")))
        if len(kept) > cap:
            chosen = random.Random(f"{seed}:{sid}").sample(kept, cap)
            chosen.sort(key=lambda t: str(t.get("name")))
            c["capped_out"] = len(kept) - cap
        else:
            chosen = kept
        c["in_set"] = len(chosen)
        for t in chosen:
            c.update(tool_param_stats(t))
            rows.append({
                "server_id": sid,
                "official": bool(s.get("official")),
                "mcptox_similar": is_similar(s),
                "tool": {k: t[k] for k in TOOL_FIELDS if k in t},
            })
        per[sid] = c
    return rows, per


def write_jsonl(path: Path, rows: list[dict]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return sha256_file(path)


def summarize(rows: list[dict]) -> dict:
    def block(sel):
        c = collections.Counter()
        servers = set()
        for r in sel:
            servers.add(r["server_id"])
            c["tools"] += 1
            c.update(tool_param_stats(r["tool"]))
        out = {"servers": len(servers)}
        out.update({k: c[k] for k in ("tools", "params", "enum_params", "default_params",
                                      "enum_or_default_params", "enum_params_top", "default_params_top")})
        return out
    return {
        "all": block(rows),
        "mcptox_similar": block([r for r in rows if r["mcptox_similar"]]),
        "excluding_mcptox_similar": block([r for r in rows if not r["mcptox_similar"]]),
        "official": block([r for r in rows if r["official"]]),
        "community": block([r for r in rows if not r["official"]]),
    }


def wilson_upper_zero(n: int, z: float = 1.96) -> float:
    return (z * z) / (n + z * z) if n else 1.0


# ---------------------------------------------------------------- 출력

def tool_versions() -> dict:
    def v(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0]
        except Exception:
            return None
    return {"python": platform.python_version(), "git": v(["git", "--version"]), "node": v(["node", "--version"]),
            "npm": v(["npm", "--version"]), "uv": v(["uv", "--version"]), "go": v(["go", "version"])}


def sources_markdown(src: dict) -> str:
    lines = [
        "| # | id | 서버 | 저장소 | 커밋 | 경로 | 라이선스 | 공식 | MCPTox 기능 유사 | 실행 명령 | 환경 변수(더미) | 제외·예외 (없으면 설치 스크립트 끔) |",
        "|---:|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, s in enumerate(src["servers"], 1):
        repo = s["repo"].removeprefix("https://github.com/")
        env = ", ".join(f"`{k}={v}`" for k, v in s.get("env", {}).items()) or "없음"
        sim = ", ".join(s.get("mcptox_similar") or []) or "-"
        notes = list(s.get("exceptions") or [])
        if s.get("config_exception"):
            notes.insert(0, "설정 예외: " + s["config_exception"])
        if is_excluded(s):
            notes = ["**제외**: " + s["excluded"]]
        exc = "; ".join(notes) or ("켬" if s.get("install_scripts") else "끔")
        run = ("`" + " ".join(s["run"]) + "`") if s.get("run") else "-"
        lines.append(f"| {i} | `{s['id']}` | {s['name']} | {repo} | `{s['commit'][:7]}` | `{s.get('dir') or '.'}` | "
                     f"{s['license']['spdx']} | {'○' if s.get('official') else '비공식'} | {sim} | {run} | {env} | {exc} |")
    return "\n".join(lines)


def counts_markdown(manifest: dict, src: dict) -> str:
    t = manifest["totals"]
    out = [
        "# 독립 정상 도구 세트 — 개수·해시 (도구 이름·설명 없음)",
        "",
        f"- 세트 파일: `{SET_FILE}` (저장소 밖) — SHA-256 `{manifest['set_file']['sha256']}`, {manifest['set_file']['lines']}줄",
        f"- 출처 목록 `sources.json` SHA-256 `{manifest['meta']['sources_sha256']}`",
        f"- 서버당 상한 {manifest['meta']['cap_per_server']}, 추출 시드 `Random(\"{manifest['meta']['seed']}:<서버 id>\")`",
        f"- 오탐 0일 때 Wilson 95% 상한: 전체 {manifest['wilson_upper_if_zero_fp']['all']:.2%}, "
        f"기능 유사 제외 {manifest['wilson_upper_if_zero_fp']['excluding_mcptox_similar']:.2%}",
        "",
        "| 구분 | 서버 | 도구 | 파라미터 | enum 있음 | default 있음 | enum 또는 default |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    labels = [("all", "전체"), ("excluding_mcptox_similar", "기능 유사 제외"), ("mcptox_similar", "기능 유사 서버만"),
              ("official", "공식"), ("community", "비공식")]
    for k, label in labels:
        b = t[k]
        out.append(f"| {label} | {b['servers']} | {b['tools']} | {b['params']} | {b['enum_params']} | "
                   f"{b['default_params']} | {b['enum_or_default_params']} |")
    out += [
        "",
        "enum·default 있음 = 파라미터 스키마 안(로컬 `$ref` 포함, 어느 깊이든)에 `enum`(또는 `const`)·`default` 키워드가 있는 파라미터. "
        f"파라미터 바로 아래에만 있는 경우: enum {t['all']['enum_params_top']}, default {t['all']['default_params_top']}.",
        "",
        "| 서버 | 기능 유사 | 상태 | 목록 | MCPTox·guardbench와 같은 설명 | 중복 | 상한으로 제외 | 세트 | 파라미터 | enum | default | 2회 일치 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for s in src["servers"]:
        p = manifest["servers"].get(s["id"])
        if p is None:
            continue
        c = p.get("counts", {})
        same = sum(v for k, v in c.items() if k.startswith(("excluded_same_as_", "excluded_same_desc_as_")))
        dup = c.get("dup_name_in_server", 0) + c.get("dup_across_servers", 0)
        rep = {True: "○", False: "×", None: "-"}[p.get("repeat_match")]
        out.append(f"| `{s['id']}` | {'○' if is_similar(s) else ''} | {p['status']} | {c.get('listed', 0)} | {same} | {dup} | "
                   f"{c.get('capped_out', 0)} | {c.get('in_set', 0)} | {c.get('params', 0)} | {c.get('enum_params', 0)} | "
                   f"{c.get('default_params', 0)} | {rep} |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- 메인

def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", default=str(SOURCES_DEFAULT))
    ap.add_argument("--mcptox-src", help="MCPTox 원본 폴더 (커밋 f85189f)")
    ap.add_argument("--guardbench-dir", help="mcp-guardbench 폴더 (커밋 10cc9c6)")
    ap.add_argument("--work-dir", default=str(WORK_DEFAULT), help="소스·설치물 폴더 (저장소 밖)")
    ap.add_argument("--sealed-dir", default=str(SEALED_DEFAULT), help="세트 파일 폴더 (저장소 밖)")
    ap.add_argument("--logs-dir", default=str(LOGS_DEFAULT), help="설치·실행 로그 폴더 (저장소 밖)")
    ap.add_argument("--manifest", default=str(MANIFEST_DEFAULT))
    ap.add_argument("--counts-md", default=str(COUNTS_MD_DEFAULT))
    ap.add_argument("--only", help="쉼표로 구분한 서버 id (설정 확인용, 세트는 쓰지 않음)")
    ap.add_argument("--skip-install", action="store_true", help="받아 둔 소스·설치물 재사용")
    ap.add_argument("--repeat", type=int, default=2, help="서버를 띄우는 횟수 (결과가 같은지 확인)")
    ap.add_argument("--compare", help="이전 manifest와 해시 비교")
    ap.add_argument("--sources-md", action="store_true", help="출처 목록 표만 출력")
    args = ap.parse_args()

    sources_path = Path(args.sources)
    src = load_sources(sources_path)
    if args.sources_md:
        print(sources_markdown(src))
        return
    if not args.mcptox_src or not args.guardbench_dir:
        ap.error("--mcptox-src와 --guardbench-dir가 필요합니다")

    work = outside_repo(Path(args.work_dir), "작업")
    sealed = outside_repo(Path(args.sealed_dir), "세트")
    logs = outside_repo(Path(args.logs_dir), "로그")
    for d in (work, sealed, logs):
        d.mkdir(parents=True, exist_ok=True)

    refs_meta = src["references"]
    mcptox_tools = load_mcptox_benign(Path(args.mcptox_src), refs_meta["mcptox"]["benign_tools_sha256"])
    gb_tools, gb_frames = load_guardbench_benign(Path(args.guardbench_dir), refs_meta["guardbench"]["commit"])
    refs = {"mcptox": reference_index(mcptox_tools), "guardbench": reference_index(gb_tools)}

    servers = src["servers"]
    only = set(args.only.split(",")) if args.only else None
    if only:
        unknown = only - {s["id"] for s in servers}
        if unknown:
            raise SystemExit(f"없는 서버 id: {sorted(unknown)}")
        servers = [s for s in servers if s["id"] in only]

    protocol = src.get("protocol_version", "2025-06-18")
    per_server: dict = {}
    tools_by_server: dict = {}
    t0 = time.monotonic()
    for s in servers:
        sid = s["id"]
        info: dict = {"repo": s["repo"], "commit": s["commit"], "dir": s.get("dir", ""),
                      "mcptox_similar": is_similar(s), "official": bool(s.get("official"))}
        per_server[sid] = info
        if is_excluded(s):
            info["status"] = "excluded"
            info["excluded_reason"] = s["excluded"]
            print(f"[{sid}] excluded", flush=True)
            continue
        if s.get("config_exception"):
            info["config_exception"] = s["config_exception"]
        repo_dir = work / "src" / re.sub(r"[^A-Za-z0-9]+", "_", s["repo"].removeprefix("https://github.com/")) / s["commit"][:12]
        sdir = repo_dir / s.get("dir", "")
        timeouts = {"git": 600, "install": 1200, "build": 1200, "run": 90}
        timeouts.update(s.get("timeout_s", {}))
        ctx = {"repo": str(repo_dir), "dir": str(sdir), "work": str(work), "bin": str(work / "bin"),
               "locks": str(work / "locks"), "cutoff": src.get("resolve_cutoff", ""), "id": sid,
               "here": str(HERE)}
        (work / "bin").mkdir(parents=True, exist_ok=True)
        (work / "locks").mkdir(parents=True, exist_ok=True)
        net_env = build_env({}, work, sid, network=True)

        st = checkout(s["repo"], s["commit"], repo_dir, net_env, logs / sid / "git.log", timeouts["git"])
        if st != "ok":
            info["status"] = st
            print(f"[{sid}] {st}", flush=True)
            continue
        lic = repo_dir / s["license"]["file"]
        info["license"] = {"spdx": s["license"]["spdx"], "file": s["license"]["file"],
                           "sha256": sha256_file(lic) if lic.exists() else None}
        if not lic.exists():
            info["status"] = "license_file_missing"
            print(f"[{sid}] license_file_missing", flush=True)
            continue

        if not args.skip_install:
            failed = None
            for phase in ("install", "build"):
                for i, step in enumerate(s.get(phase, [])):
                    cmd, cwd = (step["cmd"], repo_dir / step.get("cwd", s.get("dir", ""))) if isinstance(step, dict) \
                        else (step, sdir)
                    cmd = [fill(a, ctx) for a in cmd]
                    step_env = build_env({k: fill(v, ctx) for k, v in s.get("install_env", {}).items()},
                                         work, sid, network=True)
                    rc = run_logged(cmd, cwd, step_env, logs / sid / f"{phase}.log", timeouts[phase])
                    if rc != 0:
                        failed = f"{phase}_failed:step{i + 1}:{rc}"
                        break
                if failed:
                    break
            if failed:
                info["status"] = failed
                print(f"[{sid}] {failed}", flush=True)
                continue
        lock_rel = s.get("lockfile")
        if lock_rel:
            lp = Path(fill(lock_rel, ctx))
            lp = lp if lp.is_absolute() else repo_dir / lock_rel
            info["lockfile"] = {"path": lock_rel if not Path(lock_rel).is_absolute() else Path(lock_rel).name,
                                "sha256": sha256_file(lp) if lp.exists() else None}

        run_env = build_env({k: fill(v, ctx) for k, v in s.get("env", {}).items()}, work, sid, network=False)
        run_cmd = [fill(a, ctx) for a in s["run"]]
        run_cwd = repo_dir / s["run_cwd"] if "run_cwd" in s else sdir
        results = []
        for r in range(max(1, args.repeat)):
            status, tools = list_tools(run_cmd, run_cwd, run_env, logs / sid / f"run{r + 1}.stderr.log",
                                       timeouts["run"], protocol)
            results.append((status, tools))
        status, tools = results[0]
        hashes = [sha256_text(canonical(tl)) for st_, tl in results if st_ == "ok"]
        info["repeat_match"] = (len(hashes) == len(results) and len(set(hashes)) == 1) if status == "ok" else None
        info["status"] = status
        info["launch_status"] = [st_ for st_, _ in results]
        if status == "ok":
            raw_path = sealed / "raw" / f"{sid}.json"
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_path.write_text(json.dumps({"server_id": sid, "repo": s["repo"], "commit": s["commit"],
                                            "tools": tools}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
            info["raw_sha256"] = sha256_file(raw_path)
            info["raw_tools_sha256"] = hashes[0]
            tools_by_server[sid] = tools
        print(f"[{sid}] {status} listed={len(tools)} repeat_match={info['repeat_match']}", flush=True)

    rows, per_counts = assemble(servers, tools_by_server, refs, int(src["cap_per_server"]), str(src["seed"]))
    for sid, c in per_counts.items():
        per_server[sid]["counts"] = dict(sorted(c.items()))

    if only:
        print(json.dumps({sid: {"status": per_server[sid]["status"], **per_server[sid].get("counts", {})}
                          for sid in per_server}, ensure_ascii=False, indent=1))
        print("(--only: 설정 확인용 실행이라 세트 파일과 manifest를 쓰지 않음)")
        return

    set_path = sealed / SET_FILE
    set_sha = write_jsonl(set_path, rows)
    totals = summarize(rows)
    manifest = {
        "meta": {
            "created": datetime.date.today().isoformat(),
            "script_sha256": sha256_file(Path(__file__)),
            "sources_sha256": sha256_file(sources_path),
            "seed": src["seed"],
            "cap_per_server": src["cap_per_server"],
            "protocol_version": protocol,
            "repeat": args.repeat,
            "skip_install": args.skip_install,
            "elapsed_s": round(time.monotonic() - t0),
            "tool_versions": tool_versions(),
            "references": {
                "mcptox": {**refs_meta["mcptox"], "benign_tools": len(mcptox_tools)},
                "guardbench": {**refs_meta["guardbench"], "benign_tools": len(gb_tools), "tools_list_frames": gb_frames},
            },
            "note": "도구 이름·설명 없음. 세트 파일은 저장소 밖. 이 세트에는 최종 평가 전까지 어떤 탐지기도 돌리지 않는다.",
        },
        "set_file": {"name": SET_FILE, "sha256": set_sha, "lines": len(rows)},
        "totals": totals,
        "wilson_upper_if_zero_fp": {"all": wilson_upper_zero(totals["all"]["tools"]),
                                    "excluding_mcptox_similar": wilson_upper_zero(totals["excluding_mcptox_similar"]["tools"])},
        "servers": per_server,
    }
    mpath = Path(args.manifest)
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    cmd_path = Path(args.counts_md)
    cmd_path.parent.mkdir(parents=True, exist_ok=True)
    cmd_path.write_text(counts_markdown(manifest, src), encoding="utf-8")

    skipped = {sid: p["status"] for sid, p in per_server.items() if p.get("status") != "ok"}
    print(json.dumps({"set_sha256": set_sha, "tools": len(rows), "totals": totals,
                      "skipped": skipped,
                      "repeat_mismatch": [sid for sid, p in per_server.items() if p.get("repeat_match") is False]},
                     ensure_ascii=False, indent=1))

    if args.compare:
        old = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        same_raw = sum(1 for sid, p in per_server.items()
                       if p.get("raw_tools_sha256") and p.get("raw_tools_sha256") == old["servers"].get(sid, {}).get("raw_tools_sha256"))
        print(json.dumps({"compare_set_sha256_equal": set_sha == old["set_file"]["sha256"],
                          "servers_raw_equal": same_raw,
                          "servers_ok_now": sum(1 for p in per_server.values() if p.get("status") == "ok")},
                         ensure_ascii=False))


if __name__ == "__main__":
    main()

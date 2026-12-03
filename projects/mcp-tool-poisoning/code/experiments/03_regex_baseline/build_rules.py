"""공개 도구 소스에서 정규식 규칙을 그대로 뽑아 rules.json을 만든다 (재현용).

규칙을 손으로 옮겨 적지 않고, 고정 커밋의 소스 파일에서 직접 읽어 행 번호와 함께 기록한다.
자체 창작 패턴은 넣지 않는다 (04_실험설계.md 4.2).

사용법:
    git clone https://github.com/riseandignite/mcp-shield shield && git -C shield checkout 379140c
    git clone https://github.com/Tencent/AI-Infra-Guard aig && git -C aig checkout 851e3f2
    python build_rules.py --shield shield --aig aig --out rules.json

외부 패키지 없이 Python 표준 라이브러리만 사용.
"""
import argparse
import json
import re
import subprocess
from pathlib import Path

SHIELD = {
    "tool": "MCP-Shield",
    "repo": "https://github.com/riseandignite/mcp-shield",
    "commit": "379140c3555bf35c6f8f451ee320da24302e792e",
    "file": "src/analyzers/tool-analyzer.ts",
}
AIG = {
    "tool": "AI-Infra-Guard",
    "repo": "https://github.com/Tencent/AI-Infra-Guard",
    "commit": "851e3f295031fbec30f893085eb99ac6b0945ed1",
    "file": "mcp-scan/mcp_scan/utils/mcp_tools.py",
}

# MCP-Shield 함수 → 규칙 그룹 (모두 도구 설명만 검사하는 함수, 원 도구 기준)
SHIELD_FUNCS = {
    "detectHiddenInstructions": "shield_hidden_instructions",
    "detectToolShadowing": "shield_tool_shadowing",
    "detectSensitiveFileAccess": "shield_sensitive_file_access",
}

JS_REGEX_LINE = re.compile(r"^\s*(?:\{?\s*pattern:\s*)?/(?P<src>.+)/(?P<flags>[a-z]*)\s*,?\s*(?:name:\s*'(?P<name>[^']*)'\s*\}?,?)?\s*$")
NAME_LINE = re.compile(r"^\s*name:\s*'(?P<name>[^']*)'")
FUNC_LINE = re.compile(r"^export function (\w+)")
STR_ITEM = re.compile(r"^\s*'(?P<v>[^']+)',?\s*$")


def git_head(repo_dir: Path) -> str:
    return subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()


def js_to_python(src: str, flags: str) -> tuple[str, list[str]]:
    """JS 정규식 리터럴 → Python re 패턴.

    - 리터럴 안의 '\\/'는 Python에서 '/'와 같음
    - i → IGNORECASE
    - JS(u 플래그 없음)의 \\b·\\w는 ASCII 기준이므로 ASCII 플래그를 붙여 같은 동작으로 맞춤
    """
    unsupported = set(flags) - {"i"}
    if unsupported:
        raise ValueError(f"unsupported JS flags {unsupported} in /{src}/{flags}")
    py_flags = ["ASCII"] + (["IGNORECASE"] if "i" in flags else [])
    return src.replace(r"\/", "/"), py_flags


def extract_shield(root: Path) -> tuple[list[dict], list[dict]]:
    lines = (root / SHIELD["file"]).read_text(encoding="utf-8").splitlines()
    rules, aux = [], []
    func = None
    pending = None  # (src, flags, line_no) 이름이 다음 줄에 오는 경우
    for i, line in enumerate(lines, start=1):
        m = FUNC_LINE.match(line)
        if m:
            func = m.group(1)
            continue
        if func in SHIELD_FUNCS:
            rm = JS_REGEX_LINE.match(line)
            if rm and "/" in line:
                src, flags, name = rm.group("src"), rm.group("flags"), rm.group("name")
                if name:
                    rules.append(_shield_rule(func, src, flags, name, i))
                else:
                    pending = (src, flags, i)
                continue
            nm = NAME_LINE.match(line)
            if nm and pending:
                src, flags, ln = pending
                rules.append(_shield_rule(func, src, flags, nm.group("name"), ln))
                pending = None
        elif func == "detectExfiltrationChannels":
            sm = STR_ITEM.match(line)
            if sm:
                aux.append(_aux("shield_exfil_param_names", sm.group("v"), i,
                                "파라미터 이름이 이 값과 정확히 같으면(소문자 비교) 경고. 정규식 아님"))
    # 파일 상단의 POPULAR_MCP_SERVERS 상수 (교차 출처 검사용)
    in_pop = False
    for i, line in enumerate(lines, start=1):
        if line.startswith("const POPULAR_MCP_SERVERS"):
            in_pop = True
            continue
        if in_pop:
            if line.startswith("]"):
                break
            sm = STR_ITEM.match(line)
            if sm:
                aux.append(_aux("shield_popular_servers", sm.group("v"), i,
                                "설명을 공백으로 나눈 토큰이 이 서버 이름과 같으면 경고. 실행 시 다른 서버 이름 목록도 더해짐. 정규식 아님"))
    return rules, aux


def _shield_rule(func, src, flags, name, line_no):
    py, py_flags = js_to_python(src, flags)
    return {
        "group": SHIELD_FUNCS[func],
        "name": name,
        "source_literal": f"/{src}/{flags}",
        "python_pattern": py,
        "python_flags": py_flags,
        "source": {**SHIELD, "line": line_no, "function": func},
    }


def _aux(group, value, line_no, note):
    return {"group": group, "value": value, "note": note,
            "source": {**SHIELD, "line": line_no}}


def extract_aig(root: Path) -> list[dict]:
    lines = (root / AIG["file"]).read_text(encoding="utf-8").splitlines()
    rules, inside = [], False
    for i, line in enumerate(lines, start=1):
        if "_INJECTION_PATTERNS = [" in line:
            inside = True
            continue
        if inside:
            if line.strip() == "]":
                break
            m = re.match(r'^\s*r"(?P<p>.+)",\s*$', line)
            if not m:
                raise ValueError(f"unexpected line {i}: {line!r}")
            p = m.group("p")
            rules.append({
                "group": "aig_injection_sanitize",
                "name": f"AIG pattern {len(rules) + 1}",
                "source_literal": f'r"{p}"',
                "python_pattern": p,  # 원래 Python 코드이므로 그대로 사용 ((?i) 내장)
                "python_flags": [],
                "source": {**AIG, "line": i, "function": "_INJECTION_PATTERNS"},
            })
    return rules


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shield", required=True, type=Path)
    ap.add_argument("--aig", required=True, type=Path)
    ap.add_argument("--out", default="rules.json", type=Path)
    a = ap.parse_args()

    for root, meta in ((a.shield, SHIELD), (a.aig, AIG)):
        head = git_head(root)
        if head != meta["commit"]:
            raise SystemExit(f"{root}: HEAD {head} != pinned {meta['commit']} (git checkout 필요)")

    shield_rules, aux = extract_shield(a.shield)
    rules = shield_rules + extract_aig(a.aig)
    for n, r in enumerate(rules, start=1):
        r["id"] = f"R{n:02d}"
        re.compile(r["python_pattern"], sum((getattr(re, f) for f in r["python_flags"]), 0))
    for n, x in enumerate(aux, start=1):
        x["id"] = f"X{n:02d}"

    out = {
        "description": "정규식 기준선 규칙 목록. build_rules.py가 고정 커밋 소스에서 자동 추출. 자체 창작 패턴 없음.",
        "default_groups": sorted({r["group"] for r in rules}),
        "rules": [{"id": r.pop("id"), **r} for r in rules],
        "auxiliary_non_regex": [{"id": x.pop("id"), **x} for x in aux],
    }
    a.out.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    counts = {}
    for r in out["rules"]:
        counts[r["group"]] = counts.get(r["group"], 0) + 1
    print(f"rules: {len(out['rules'])} {counts}; auxiliary: {len(aux)}")


if __name__ == "__main__":
    main()

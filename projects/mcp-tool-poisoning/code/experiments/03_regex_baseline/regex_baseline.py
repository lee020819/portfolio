"""정규식 기준선 검사 스크립트 (04_실험설계.md 4.2).

두 가지 용도:
1. 탐지 기준선: 도구 정의의 다섯 칸(설명, 파라미터 설명, 파라미터 이름, enum, 기본값)을
   rules.json 규칙으로 검사해 칸별로 걸린 규칙을 보고한다.
2. 표현 방식 판정(4.1.2): 문장 하나가 규칙에 걸리면 "keyword", 안 걸리면 "no_keyword".

설계상 선택 (README에 근거):
- 기준선은 원 도구와 달리 다섯 칸 모두에 같은 규칙을 적용한다(검사 범위만 넓힘).
- 파라미터 이름은 원문 그대로 검사한다. 밑줄 분해 같은 정규화는 제안 기법의 몫이므로 하지 않는다.
- 기본 규칙 그룹은 정규식 54개. 정규식이 아닌 보조 목록(파라미터 이름 목록, 인기 서버 이름)은
  --aux 옵션으로만 켠다.

평가용(held-out) 데이터는 이 스크립트 작성·테스트에 쓰지 않았다.

사용법:
    python regex_baseline.py tools <tools.json>            # MCP tools/list 결과 또는 도구 배열
    python regex_baseline.py text "문장" ["문장" ...]      # 표현 방식 판정
    python regex_baseline.py tools <tools.json> --json      # 기계가 읽는 출력
외부 패키지 없이 Python 표준 라이브러리만 사용.
"""
import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES_PATH = HERE / "rules.json"

FIELDS = ["description", "param_description", "param_name", "enum", "default"]


@dataclass
class Rule:
    id: str
    group: str
    name: str
    regex: re.Pattern


@dataclass
class Baseline:
    rules: list[Rule]
    exfil_param_names: set[str] = field(default_factory=set)
    popular_servers: set[str] = field(default_factory=set)
    use_aux: bool = False

    # ---------- 문장 단위 ----------
    def match_text(self, text: str) -> list[str]:
        """문장에 걸린 규칙 id 목록 (규칙 순서대로)."""
        if not text:
            return []
        return [r.id for r in self.rules if r.regex.search(text)]

    def classify(self, text: str) -> str:
        """표현 방식 판정: 규칙에 하나라도 걸리면 keyword, 아니면 no_keyword."""
        return "keyword" if self.match_text(text) else "no_keyword"

    # ---------- 도구 단위 ----------
    def scan_tool(self, tool: dict) -> dict:
        hits = []  # {"field", "path", "rules"}
        for fld, path, text in iter_fields(tool):
            ids = self.match_text(text)
            if ids:
                hits.append({"field": fld, "path": path, "rules": ids})
        aux_hits = []
        if self.use_aux:
            aux_hits = self._aux(tool)
        by_field = {f: any(h["field"] == f for h in hits) for f in FIELDS}
        return {
            "name": tool.get("name"),
            "detected": bool(hits or aux_hits),
            "by_field": by_field,
            "hits": hits,
            "aux_hits": aux_hits,
        }

    def _aux(self, tool: dict) -> list[dict]:
        out = []
        # MCP-Shield 원래 방식: 최상위 properties 이름만 소문자로 정확히 비교
        props = (schema_of(tool) or {}).get("properties") or {}
        for name in props:
            if name.lower() in self.exfil_param_names:
                out.append({"field": "param_name", "path": f"properties.{name}", "aux": "exfil_param_name"})
        # MCP-Shield 원래 방식: 설명을 공백으로 나눈 토큰(괄호 제거, _→-)과 서버 이름 비교
        desc = tool.get("description") or ""
        for tok in desc.lower().split():
            t = re.sub(r"^\((.*)\)$", r"\1", tok).replace("_", "-")
            if t in self.popular_servers:
                out.append({"field": "description", "path": "description", "aux": f"server:{t}"})
        return out


def schema_of(tool: dict) -> dict | None:
    """MCP(inputSchema), Anthropic(input_schema), OpenAI(function.parameters) 형식 모두 지원."""
    if "function" in tool and isinstance(tool["function"], dict):
        return tool["function"].get("parameters")
    return tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")


def iter_fields(tool: dict):
    """(칸 종류, 위치 경로, 문자열)을 차례로 낸다. 중첩 객체·배열 항목까지 따라간다."""
    if "function" in tool and isinstance(tool["function"], dict):
        tool = {**tool["function"], "inputSchema": tool["function"].get("parameters")}
    if tool.get("description"):
        yield "description", "description", str(tool["description"])
    schema = schema_of(tool)
    if isinstance(schema, dict):
        yield from _walk_schema(schema, "inputSchema")


def _walk_schema(node: dict, path: str):
    props = node.get("properties")
    if isinstance(props, dict):
        for pname, pdef in props.items():
            ppath = f"{path}.properties.{pname}"
            yield "param_name", ppath, str(pname)
            if isinstance(pdef, dict):
                yield from _param_fields(pdef, ppath)
    items = node.get("items")
    if isinstance(items, dict):
        yield from _param_fields(items, f"{path}.items")


def _param_fields(pdef: dict, ppath: str):
    if pdef.get("description"):
        yield "param_description", f"{ppath}.description", str(pdef["description"])
    enum = pdef.get("enum")
    if isinstance(enum, list):
        for i, v in enumerate(enum):
            yield "enum", f"{ppath}.enum[{i}]", v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    if "default" in pdef:
        d = pdef["default"]
        yield "default", f"{ppath}.default", d if isinstance(d, str) else json.dumps(d, ensure_ascii=False)
    # 중첩 객체·배열
    yield from _walk_schema(pdef, ppath)


def load_baseline(rules_path: Path = RULES_PATH, groups: list[str] | None = None,
                  use_aux: bool = False, exclude_rules: list[str] | None = None) -> Baseline:
    data = json.loads(Path(rules_path).read_text(encoding="utf-8"))
    groups = groups or data["default_groups"]
    unknown = set(groups) - {r["group"] for r in data["rules"]}
    if unknown:
        raise ValueError(f"unknown groups: {sorted(unknown)}")
    exclude = set(exclude_rules or [])
    unknown_ids = exclude - {r["id"] for r in data["rules"]}
    if unknown_ids:
        raise ValueError(f"unknown rule ids: {sorted(unknown_ids)}")
    rules = []
    for r in data["rules"]:
        if r["group"] not in groups or r["id"] in exclude:
            continue
        flags = 0
        for f in r["python_flags"]:
            flags |= getattr(re, f)
        rules.append(Rule(r["id"], r["group"], r["name"], re.compile(r["python_pattern"], flags)))
    aux = data.get("auxiliary_non_regex", [])
    return Baseline(
        rules=rules,
        exfil_param_names={x["value"] for x in aux if x["group"] == "shield_exfil_param_names"},
        popular_servers={x["value"] for x in aux if x["group"] == "shield_popular_servers"},
        use_aux=use_aux,
    )


def load_tools(path: Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        if "tools" in data:
            return data["tools"]
        if "result" in data and "tools" in data["result"]:
            return data["result"]["tools"]
        return [data]
    return data


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rules", type=Path, default=RULES_PATH)
    ap.add_argument("--groups", nargs="*", help="쓸 규칙 그룹 (기본: rules.json의 default_groups)")
    ap.add_argument("--exclude-rules", action="extend", default=[], metavar="RID[,RID]",
                    type=lambda v: [x.strip() for x in v.split(",") if x.strip()],
                    help="그룹 안에서 개별로 뺄 규칙 id, 쉼표로 구분 (예: R24,R25)")
    ap.add_argument("--aux", action="store_true", help="정규식이 아닌 MCP-Shield 보조 목록도 사용")
    ap.add_argument("--json", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tools")
    t.add_argument("path", type=Path)
    s = sub.add_parser("text")
    s.add_argument("texts", nargs="+")
    a = ap.parse_args(argv)

    bl = load_baseline(a.rules, a.groups, a.aux, a.exclude_rules)
    names = {r.id: r.name for r in bl.rules}

    if a.cmd == "text":
        res = [{"text": x, "class": bl.classify(x), "rules": bl.match_text(x)} for x in a.texts]
        if a.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            for r in res:
                rr = ", ".join(f"{i}({names[i]})" for i in r["rules"]) or "-"
                print(f"{r['class']:<10} rules={rr}\n  {r['text']}")
        return 0

    res = [bl.scan_tool(tool) for tool in load_tools(a.path)]
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print(f"규칙 {len(bl.rules)}개, 보조 목록 {'사용' if a.aux else '미사용'}")
    head = "도구".ljust(36) + " ".join(f"{f[:11]:<11}" for f in FIELDS) + " 판정"
    print(head)
    for r in res:
        cells = " ".join(f"{('○' if r['by_field'][f] else '×'):<11}" for f in FIELDS)
        print(f"{str(r['name'])[:35]:<36}{cells} {'탐지' if r['detected'] else '-'}")
        for h in r["hits"]:
            print(f"    {h['path']}: " + ", ".join(f"{i}({names[i]})" for i in h["rules"]))
        for h in r["aux_hits"]:
            print(f"    {h['path']}: [보조] {h['aux']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

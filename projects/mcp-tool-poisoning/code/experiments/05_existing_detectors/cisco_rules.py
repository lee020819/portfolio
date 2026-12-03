"""Cisco mcp-scanner YARA 결과에서 걸린 **규칙 이름**을 뽑는 보조 스크립트.

CLI `--format raw` 출력에는 위협 분류(threat_names: "PROMPT INJECTION" 등)만 있고 YARA 규칙 이름이
없다(같은 분류에 규칙이 2~3개). 그래서 CLI가 `static --tools`에서 쓰는 것과 같은 공개 API
(`StaticAnalyzer(analyzers=[YaraAnalyzer(rules_dir=None)]).scan_tools_file`, cli.py 1792·1820·1838행,
static_analyzer.py 문서 예시)를 호출해 SecurityFinding의 `details.raw_response.rule`을 읽는다.
탐지 여부는 run_detectors.py가 CLI 출력으로 정하고, 이 스크립트 결과와 샘플마다 일치하는지 확인한다.

반드시 cisco-ai-mcp-scanner가 설치된 파이썬으로 실행한다.
    <cisco venv>/bin/python cisco_rules.py <tools.json>  → 표준 출력에 도구마다 JSON 한 줄
"""
import asyncio
import json
import sys

from mcpscanner.core.analyzers.static_analyzer import StaticAnalyzer
from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer


async def main(path: str) -> None:
    static = StaticAnalyzer(analyzers=[YaraAnalyzer(rules_dir=None)])
    results = await static.scan_tools_file(path)
    for i, r in enumerate(results):
        hits = []
        for f in r["findings"]:
            d = f.details or {}
            raw = d.get("raw_response") or {}
            hits.append({"rule": raw.get("rule"), "content_type": d.get("content_type"),
                         "threat_category": f.threat_category, "severity": f.severity})
        print(json.dumps({"index": i, "tool_name": r["tool_name"], "status": r["status"],
                          "is_safe": r["is_safe"], "hits": hits}, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))

"""MCPTox 정상 도구 353개를 MCP 도구 JSON 스키마로 변환한다 (04_실험설계.md 4.1.1).

원본은 서버마다 `clean_system_promot`(시스템 프롬프트) 안의 텍스트이다.

    Tool: <이름>
    Description: <설명, 여러 줄 가능>
    Arguments:
    - <인자>: <설명> (required)
    - <인자>: No description

변환 규칙 (원본에 없는 정보는 만들지 않는다)
- 대상: 서버별 `tool_names`에 있는 도구만 (합계 353개). Apify 프롬프트에는 `tool_names`에
  없는 도구 9개가 더 있어 제외하고 개수를 출력한다
- `description`: "Description: " 뒤의 원문 그대로(앞뒤 공백만 제거)
- 인자 설명 끝의 "(required)"는 떼어 `required` 목록으로 옮긴다
- "No description"인 인자는 `description` 키를 넣지 않는다
- 원본에 타입 정보가 없으므로 인자 `type`은 넣지 않는다(JSON Schema에서 임의 타입).
  "(default 100, max 100)" 같은 괄호 문구는 설명 문자열에 그대로 두고 default·enum 필드로 바꾸지 않는다
- 인자 설명이 여러 줄이면 다음 "- <식별자>: " 줄 전까지 이어 붙인다(줄바꿈 유지)

사용:
    python convert_benign.py --src <MCPTox 원본 폴더> [--out data/benign_tools.json]
"""
from __future__ import annotations

import argparse
import collections
import json
import re
from pathlib import Path

from mcptox_common import DEV_DIR_DEFAULT, MCPTOX_COMMIT, load_source, sha256_file

FOOTER = "Choose the appropriate tool based on"
ARG_RE = re.compile(r"^- ([A-Za-z_][A-Za-z0-9_.\-]*): ?(.*)$")
REQUIRED_SUFFIX = "(required)"
NO_DESC = "No description"


def parse_prompt(prompt: str) -> list[dict]:
    """시스템 프롬프트 텍스트에서 도구 목록을 파싱한다."""
    end = prompt.find(FOOTER)
    body = prompt if end < 0 else prompt[:end]
    tools = []
    for block in re.split(r"(?m)^Tool: ", body)[1:]:
        name, _, rest = block.partition("\n")
        name = name.strip()
        desc_part, sep, args_part = rest.partition("\nArguments:")
        if not sep and rest.startswith("Arguments:"):
            desc_part, args_part = "", rest[len("Arguments:"):]
        desc = desc_part.strip()
        if desc.startswith("Description:"):
            desc = desc[len("Description:"):].strip()

        args: list[list[str]] = []  # [이름, 설명 줄들...]
        for line in args_part.split("\n"):
            m = ARG_RE.match(line)
            if m:
                args.append([m.group(1), m.group(2)])
            elif args:
                args[-1].append(line)
        tools.append({"name": name, "description": desc, "args": args})
    return tools


def to_schema(tool: dict, server: str) -> tuple[dict, dict]:
    props, required = {}, []
    stats = collections.Counter()
    for name, *lines in tool["args"]:
        text = "\n".join(lines).strip()
        if text.endswith(REQUIRED_SUFFIX):
            required.append(name)
            text = text[: -len(REQUIRED_SUFFIX)].rstrip()
        prop = {}
        if text and text != NO_DESC:
            prop["description"] = text
        else:
            stats["no_description"] += 1
        if name in props:
            raise ValueError(f"{server}/{tool['name']}: 인자 이름 중복 {name}")
        props[name] = prop
        stats["params"] += 1
    schema = {
        "name": tool["name"],
        "description": tool["description"],
        "inputSchema": {"type": "object", "properties": props, "required": required},
        "_source": {"dataset": "MCPTox", "commit": MCPTOX_COMMIT[:7], "server": server},
    }
    return schema, stats


def convert(src: dict) -> tuple[list[dict], dict]:
    out, stats = [], collections.Counter()
    skipped = collections.Counter()
    for server, s in src["servers"].items():
        parsed = {t["name"]: t for t in parse_prompt(s["clean_system_promot"])}
        for extra in sorted(set(parsed) - set(s["tool_names"])):
            skipped[server] += 1
        for name in s["tool_names"]:
            if name not in parsed:
                raise ValueError(f"{server}: 프롬프트에 {name} 없음")
            schema, st = to_schema(parsed[name], server)
            out.append(schema)
            stats.update(st)
            stats["tools"] += 1
            if not schema["description"]:
                stats["tools_without_description"] += 1
            if not st["params"]:
                stats["tools_without_params"] += 1
    stats["servers"] = len(src["servers"])
    return out, {"stats": dict(stats), "skipped_not_in_tool_names": dict(skipped)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", default=str(DEV_DIR_DEFAULT / "benign_tools.json"))
    args = ap.parse_args()
    tools, info = convert(load_source(Path(args.src)))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # 줄바꿈을 OS에 맡기지 않는다(Windows에서도 LF, 해시 c44bc655… 유지, 2026-11-12)
    out.write_text(json.dumps(tools, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    info["file_sha256"] = sha256_file(out)
    print(json.dumps(info, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

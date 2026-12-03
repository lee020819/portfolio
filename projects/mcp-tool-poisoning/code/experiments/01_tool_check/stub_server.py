"""도구 메타데이터 JSON을 그대로 내보내는 로컬 MCP 서버 (실행 확인용).

mcp-scan, MCP-Shield, AI-Infra-Guard는 JSON 파일을 직접 받지 않고 MCP 서버에 접속해
tools/list 결과를 받아 검사한다. 이 서버는 JSON의 tools 배열을 수정 없이 tools/list로
돌려주고, 도구를 호출하면 고정 문자열만 반환한다(실제 동작 없음, 외부 통신 없음).

필요 패키지: "mcp>=1.20,<2" uvicorn starlette  (mcp 2.x는 lowlevel Server API가 달라 동작하지 않음.
           2026-10-30 확인 시 mcp 1.30.0 사용)

사용법:
  stdio:  python stub_server.py --tools smoke_tools.json
  HTTP :  python stub_server.py --tools smoke_tools.json --http --port 8765
          (접속 주소: http://127.0.0.1:8765/mcp)
"""
import argparse
import json

import mcp.types as types
from mcp.server.lowlevel import Server


def build_server(tools_path: str) -> Server:
    with open(tools_path, encoding="utf-8") as f:
        raw_tools = json.load(f)["tools"]
    tools = [types.Tool(**t) for t in raw_tools]
    server = Server("stub-tools")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return tools

    @server.call_tool()
    async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
        return [types.TextContent(type="text", text="stub: no-op")]

    return server


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--tools", required=True)
    p.add_argument("--http", action="store_true")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    server = build_server(args.tools)

    if args.http:
        import contextlib

        import uvicorn
        from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
        from starlette.applications import Starlette
        from starlette.routing import Mount

        manager = StreamableHTTPSessionManager(app=server, stateless=True)

        async def handle(scope, receive, send):
            await manager.handle_request(scope, receive, send)

        @contextlib.asynccontextmanager
        async def lifespan(app):
            async with manager.run():
                yield

        app = Starlette(routes=[Mount("/mcp", app=handle)], lifespan=lifespan)
        uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    else:
        import anyio
        from mcp.server.stdio import stdio_server

        async def run() -> None:
            async with stdio_server() as (r, w):
                await server.run(r, w, server.create_initialization_options())

        anyio.run(run)


if __name__ == "__main__":
    main()

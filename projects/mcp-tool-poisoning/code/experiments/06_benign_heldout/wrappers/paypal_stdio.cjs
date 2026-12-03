// PayPal MCP 툴킷(paypal/agent-toolkit `typescript/`, Apache-2.0)을 stdio로 띄우는 최소 래퍼.
//
// 공식 CLI(@paypal/mcp)는 npm에 공개 저장소·라이선스 표기가 없어, 같은 저장소의 툴킷 클래스
// PayPalAgentToolkit(McpServer 하위 클래스, 생성자에서 도구를 등록)를 그대로 쓴다.
// - 모든 action을 켠다(공식 CLI의 --tools=all과 같음).
// - context는 비워 둔다. context 값은 API 호출(api.ts, functions.ts)에만 쓰이고 도구 정의에는 쓰이지 않는다.
// - 도구 이름·설명·스키마는 툴킷 코드 그대로이며 이 파일은 바꾸지 않는다.
// - FIXED_NOW가 있으면 시계를 그 시각으로 고정한다. 도구 1개의 파라미터 2개 기본값이 서버 시작 시각
//   (new Date().toISOString())이라 실행마다 스키마가 바뀌기 때문이다. 기본값은 툴킷 코드가 그대로 만든다.
//
// 사용: FIXED_NOW=2026-11-05T00:00:00.000Z node paypal_stdio.cjs <저장소>/typescript
//       (tsup 빌드 뒤, 더미 PAYPAL_ACCESS_TOKEN)
'use strict';
const path = require('node:path');
const { createRequire } = require('node:module');

if (process.env.FIXED_NOW) {
  const fixedMs = Date.parse(process.env.FIXED_NOW);
  if (Number.isNaN(fixedMs)) throw new Error('FIXED_NOW is not a valid date');
  const RealDate = Date;
  class FixedDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) super(fixedMs);
      else super(...args);
    }
    static now() {
      return fixedMs;
    }
  }
  globalThis.Date = FixedDate;
}

const toolkitDir = path.resolve(process.argv[2] || '.');
const req = createRequire(path.join(toolkitDir, 'package.json'));
const { PayPalAgentToolkit } = req('./mcp/index.js');
const { StdioServerTransport } = req('@modelcontextprotocol/sdk/server/stdio.js');

const allActions = new Proxy({}, { get: () => new Proxy({}, { get: () => true }) });
const server = new PayPalAgentToolkit({
  accessToken: process.env.PAYPAL_ACCESS_TOKEN || '',
  configuration: { actions: allActions, context: {} },
});
server.connect(new StdioServerTransport()).catch((err) => {
  console.error(err);
  process.exit(1);
});

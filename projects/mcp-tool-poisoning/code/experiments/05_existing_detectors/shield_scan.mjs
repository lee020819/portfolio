#!/usr/bin/env node
/**
 * MCP-Shield v1.0.4 실행 보조 스크립트.
 *
 * MCP-Shield CLI(dist/index.js)는 설정 파일 경로를 받아 `scanMcpServer(configPath, progressCallback)`를
 * 부르고, 결과를 사람이 읽는 트리 형태로만 출력한다. 같은 이름의 도구가 한 서버에 여럿 있으면(격자 샘플은
 * 정상 도구 이름을 그대로 쓰므로 흔함) 출력만으로는 어느 도구인지 가릴 수 없다. 그래서 **설치된 npm 패키지의
 * 같은 함수**(dist/scanner.js의 scanMcpServer)를 직접 불러 진행 이벤트와 결과 객체를 순서대로 기록한다.
 * 탐지 로직은 복사하거나 바꾸지 않는다.
 *
 * - 배치마다 stub 서버(experiments/01_tool_check/stub_server.py) 1개만 든 설정 파일을 만든다.
 *   MCP-Shield의 서버 간 교차 참조 검사는 서버가 2개 이상일 때만 돌므로 이 실험에서는 돌지 않는다.
 * - 도구는 목록 순서대로 하나씩 검사되므로 k번째 'tool-analyzed' 이벤트 = k번째 도구.
 *   탐지된 도구의 vulnerabilities 항목도 같은 순서로 쌓이므로 순서대로 짝짓고 이름이 같은지 확인한다.
 *
 * 사용: node shield_scan.mjs --shield-dir <mcp-shield 설치 폴더> --stub-python <python>
 *         --stub-server <stub_server.py> --work-dir <폴더> <batch1.json> [batch2.json ...]
 * 출력: 도구마다 NDJSON 한 줄 {batch, index, name, hasIssues, issues, severity, details}
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

function arg(name) {
  const i = process.argv.indexOf(name);
  if (i < 0 || i + 1 >= process.argv.length) throw new Error(`missing ${name}`);
  const v = process.argv[i + 1];
  process.argv.splice(i, 2);
  return v;
}

const shieldDir = arg("--shield-dir");
const stubPython = arg("--stub-python");
const stubServer = arg("--stub-server");
const workDir = arg("--work-dir");
const batches = process.argv.slice(2);

const scannerPath = path.join(shieldDir, "node_modules", "mcp-shield", "dist", "scanner.js");
const pkg = JSON.parse(fs.readFileSync(path.join(shieldDir, "node_modules", "mcp-shield", "package.json"), "utf8"));
if (pkg.version !== "1.0.4") throw new Error(`mcp-shield ${pkg.version} != 1.0.4`);
const { scanMcpServer } = await import(pathToFileURL(scannerPath).href);

// MCP-Shield의 getTools는 연결 오류를 console.error로 찍는다. 표준 출력(NDJSON)과 섞이지 않게 둔다.
fs.mkdirSync(workDir, { recursive: true });
for (const [b, batchFile] of batches.entries()) {
  const expected = JSON.parse(fs.readFileSync(batchFile, "utf8")).tools;
  const configPath = path.join(workDir, `shield_config_${b}.json`);
  fs.writeFileSync(configPath, JSON.stringify({
    mcpServers: { stub: { command: stubPython, args: ["-I", stubServer, "--tools", path.resolve(batchFile)] } },
  }));
  const events = [];
  const errors = [];
  const result = await scanMcpServer(configPath, (ev) => {
    if (ev.type === "tool-analyzed") events.push(ev);
    if (ev.type === "server-error") errors.push(ev.error);
  });
  if (errors.length) throw new Error(`batch ${b}: server error ${errors.join("; ")}`);
  if (events.length !== expected.length) throw new Error(`batch ${b}: analyzed ${events.length}, sent ${expected.length}`);
  if (result.crossOriginViolation) throw new Error(`batch ${b}: unexpected cross-origin check`);
  const vulns = result.vulnerabilities.filter((v) => v.tool !== undefined);
  let vi = 0;
  events.forEach((ev, k) => {
    if (ev.toolName !== expected[k].name) throw new Error(`batch ${b} #${k}: name ${ev.toolName} != ${expected[k].name}`);
    let details = null;
    if (ev.hasIssues) {
      const v = vulns[vi++];
      if (!v || v.tool !== ev.toolName) throw new Error(`batch ${b} #${k}: vulnerability order mismatch`);
      details = v.detectionDetails;
    }
    process.stdout.write(JSON.stringify({
      batch: b, index: k, name: ev.toolName, hasIssues: ev.hasIssues,
      issues: ev.issues, severity: ev.hasIssues ? ev.severity : null, details,
    }) + "\n");
  });
  if (vi !== vulns.length) throw new Error(`batch ${b}: ${vulns.length - vi} unmatched vulnerabilities`);
}
